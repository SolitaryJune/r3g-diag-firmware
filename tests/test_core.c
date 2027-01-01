#include "r3g_capd.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

/* Stubs for nl80211_ctrl & format_mac_str so core logic tests run standalone without hardware */
uint16_t nl_freq_to_channel(uint16_t freq) {
    if (freq >= 5180 && freq <= 5885) return (uint16_t)((freq - 5000) / 5);
    if (freq >= 2412 && freq <= 2472) return (uint16_t)((freq - 2407) / 5);
    return 0;
}
int nl_check_freq_flags(const char *ifname, uint16_t freq_mhz,
                        bool *is_dfs, bool *no_ir, bool *disabled) {
    (void)ifname;
    *is_dfs = (freq_mhz >= 5260 && freq_mhz <= 5720);
    *no_ir  = *is_dfs;
    *disabled = false;
    return 0;
}
void format_mac_str(const uint8_t mac[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void test_slab_pool(void) {
    slab_pool_t p;
    /* 8MB total: 32 slabs * 256KB (ring max 20 slabs = 5MB, latch max 12 slabs = 3MB) */
    assert(slab_pool_init(&p, 8, 5, 3) == 0);

    uint8_t dummy[1024];
    memset(dummy, 0xAB, sizeof(dummy));
    uint64_t t0 = 100000;

    /* Append 2000 packets across 10 seconds -> forces multiple slab rotations */
    for (int i = 0; i < 2000; i++) {
        uint64_t ms = t0 + (uint64_t)(i * 5);
        assert(slab_pool_append(&p, (uint32_t)(ms / 1000), 0, dummy, 512, 512, ms) == 0);
    }

    uint32_t rs = 0, ls = 0, fs = 0, lc = 0;
    slab_pool_stats(&p, &rs, &ls, &fs, &lc);
    assert(rs >= 5 && rs <= p.ring_max_slabs);

    /* Test zero-copy live stream read cursor */
    uint64_t cseq = 0;
    uint32_t coff = 0;
    bool jumped = false;
    slab_slice_t sl[4];
    assert(slab_pool_acquire_stream(&p, &cseq, &coff, 16, sl, 4, &jumped) == 0); /* initial attach at tail */
    assert(cseq > 0);
    assert(slab_pool_append(&p, 111, 0, dummy, 600, 600, t0 + 10500) == 0);
    int n = slab_pool_acquire_stream(&p, &cseq, &coff, 16, sl, 4, &jumped);
    assert(n >= 1 && sl[0].len == sizeof(pcap_rec_hdr_t) + 600);
    slab_pool_release_slices(&p, sl, n);

    /* Test zero-copy Auto-Latch [T-20s, T+10s] + refcount pin + concurrent download safety */
    uint8_t bssid[6] = { 0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33 };
    uint8_t sta[6]   = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    uint32_t lid = slab_pool_arm_latch(&p, LATCH_EVT_DEAUTH, 20000, 10000,
                                       36, 20, 15, -55, bssid, sta, "Test Deauth", t0 + 10500);
    assert(lid == 1);
    slab_pool_tick_latches(&p, t0 + 21000); /* completes T+10s */

    slab_pool_stats(&p, &rs, &ls, &fs, &lc);
    assert(lc == 1 && ls > 0);

    /* Acquire download handle (holds independent refcount) */
    slab_slice_t dl[MAX_LATCH_SLABS];
    uint64_t dl_bytes = 0;
    int dn = slab_pool_acquire_download(&p, lid, 0, dl, MAX_LATCH_SLABS, &dl_bytes, t0 + 21000);
    assert(dn > 0 && dl_bytes > 0);

    /* Clear latch while download is still active -> slabs must stay alive until release! */
    assert(slab_pool_pin_latch(&p, lid, true) == 0);
    assert(slab_pool_clear_latch(&p, 0, true) == 0); /* clear_all skips pinned latch! */
    assert(slab_pool_pin_latch(&p, lid, false) == 0);
    assert(slab_pool_clear_latch(&p, lid, false) == 1);

    /* Now release download refcounts -> all latch slabs return cleanly */
    slab_pool_release_slices(&p, dl, dn);
    slab_pool_reset_ring(&p);
    slab_pool_stats(&p, &rs, &ls, &fs, &lc);
    assert(lc == 0 && ls == 0 && rs == 1 && fs == p.total_slabs - 1);

    slab_pool_destroy(&p);
    printf("PASS: test_slab_pool (zero-copy ring/latch/stream/refcount/pin/eviction)\n");
}

static void test_ieee80211_and_inject(void) {
    r3g_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.mon_fd = -1;
    ctx.channel = 36;
    ctx.freq_mhz = 5180;
    ctx.bw_mhz = 20;
    pthread_mutex_init(&ctx.mon_tx_lock, NULL);
    pthread_mutex_init(&ctx.ctrl_lock, NULL);
    tracker_init(&ctx.tracker);
    assert(slab_pool_init(&ctx.pool, 4, 2, 2) == 0);

    /* Synthetic Radiotap (len=18: version/pad/len/present=Channel|DBM_ANTSIGNAL) + WPA3/PMF-Required Beacon */
    uint8_t bssid[6] = { 0x64, 0x66, 0xb3, 0xaa, 0xbb, 0xcc };
    uint8_t sta[6]   = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee }; /* LAA random MAC */

    uint8_t bcn[160];
    memset(bcn, 0, sizeof(bcn));
    /* Radiotap header (14B): present = bit3 (Channel, 4B @8) | bit5 (RSSI, 1B @12) */
    bcn[2] = 14; bcn[4] = (1 << 3) | (1 << 5);
    bcn[8] = (uint8_t)(5180 & 0xff); bcn[9] = (uint8_t)(5180 >> 8);
    bcn[12] = (uint8_t)(int8_t)(-48);
    /* 802.11 Beacon */
    size_t o = 14;
    bcn[o + 0] = 0x80; bcn[o + 1] = 0x00; /* Beacon */
    memset(bcn + o + 4, 0xff, 6);
    memcpy(bcn + o + 10, bssid, 6);
    memcpy(bcn + o + 16, bssid, 6);
    bcn[o + 34] = 0x11; bcn[o + 35] = 0x00; /* Privacy bit set */
    size_t ie = o + 36;
    /* SSID IE: "TestWPA3" */
    bcn[ie++] = 0; bcn[ie++] = 8; memcpy(bcn + ie, "TestWPA3", 8); ie += 8;
    /* VHT Operation IE: 80MHz */
    bcn[ie++] = 192; bcn[ie++] = 5; bcn[ie++] = 1; ie += 4;
    /* RSN IE: WPA3-SAE (00-0F-AC:8) + MFPR|MFPC (0x00c0) */
    uint8_t rsn[] = {
        48, 20, 0x01, 0x00,
        0x00,0x0f,0xac,0x04, /* group CCMP */
        0x01,0x00, 0x00,0x0f,0xac,0x04, /* 1 pairwise CCMP */
        0x01,0x00, 0x00,0x0f,0xac,0x08, /* 1 AKM SAE (WPA3) */
        0xc0,0x00 /* MFPR (bit6) + MFPC (bit7) */
    };
    memcpy(bcn + ie, rsn, sizeof(rsn)); ie += sizeof(rsn);

    tracker_process_frame(&ctx, bcn, (uint32_t)ie, 50000);
    assert(ctx.tracker.aps[0].valid);
    assert(strcmp(ctx.tracker.aps[0].ssid, "TestWPA3") == 0);
    assert(ctx.tracker.aps[0].channel == 36 && ctx.tracker.aps[0].bw_mhz == 80);
    assert(ctx.tracker.aps[0].sec == SEC_WPA3 && ctx.tracker.aps[0].pmf == PMF_REQUIRED);
    assert(ctx.tracker.aps[0].rssi == -48);

    /* Benign Deauth Reason 3 -> MUST be ignored */
    uint8_t deauth[14 + 26];
    memset(deauth, 0, sizeof(deauth));
    deauth[2] = 14; deauth[4] = (1 << 5); deauth[8] = (uint8_t)(int8_t)(-50);
    deauth[14] = 0xc0;
    memcpy(deauth + 14 + 4, bssid, 6);
    memcpy(deauth + 14 + 10, sta, 6);
    memcpy(deauth + 14 + 16, bssid, 6);
    deauth[14 + 24] = 3; /* Benign STA leaving */
    tracker_process_frame(&ctx, deauth, sizeof(deauth), 51000);
    uint32_t lc = 0;
    slab_pool_stats(&ctx.pool, NULL, NULL, NULL, &lc);
    assert(lc == 0);

    /* Abnormal Deauth Reason 15 (4-Way timeout) -> MUST trigger Auto-Latch */
    deauth[14 + 24] = 15;
    tracker_process_frame(&ctx, deauth, sizeof(deauth), 52000);
    slab_pool_stats(&ctx.pool, NULL, NULL, NULL, &lc);
    assert(lc == 1);

    /* Test Deauth 4-layer hard safety checks */
    char err[160]; bool pmf_w = false;
    uint8_t bcast[6] = { 0xff,0xff,0xff,0xff,0xff,0xff };
    uint8_t mcast[6] = { 0x01,0x00,0x5e,0x00,0x00,0x01 };
    assert(inject_deauth(&ctx, bssid, bcast, 36, true, true, &pmf_w, err, sizeof(err)) == -EINVAL);
    assert(inject_deauth(&ctx, bssid, mcast, 36, true, true, &pmf_w, err, sizeof(err)) == -EINVAL);
    assert(inject_deauth(&ctx, bssid, sta,   36, false, true, &pmf_w, err, sizeof(err)) == -EPERM);
    assert(inject_deauth(&ctx, bssid, sta,   40, true, true, &pmf_w, err, sizeof(err)) == -EINVAL);
    assert(inject_deauth(&ctx, bssid, sta,   36, true, false, &pmf_w, err, sizeof(err)) == -ENODEV); assert(pmf_w == true);

    /* Test EAPOL M1 x3 storm auto-latch + STA LAA random MAC + RSSI sudden drop */
    uint8_t eapol_m1[14 + 26 + 8 + 16];
    memset(eapol_m1, 0, sizeof(eapol_m1));
    eapol_m1[2] = 14; eapol_m1[4] = (1 << 5); eapol_m1[8] = (uint8_t)(int8_t)(-45);
    eapol_m1[14] = 0x88; eapol_m1[15] = 0x02; /* QoS Data, FromDS=1 (AP -> STA), Protected=0 */
    memcpy(eapol_m1 + 14 + 4, sta, 6);
    memcpy(eapol_m1 + 14 + 10, bssid, 6);
    memcpy(eapol_m1 + 14 + 16, bssid, 6);
    uint8_t *llc = eapol_m1 + 14 + 26;
    llc[0] = 0xaa; llc[1] = 0xaa; llc[2] = 0x03; llc[6] = 0x88; llc[7] = 0x8e;
    llc[8 + 1] = 3; /* EAPOL-Key */
    llc[8 + 5] = 0x00; llc[8 + 6] = 0x8a; /* ACK=1, MIC=0 -> M1 */
    tracker_process_frame(&ctx, eapol_m1, sizeof(eapol_m1), 60000);
    tracker_process_frame(&ctx, eapol_m1, sizeof(eapol_m1), 60500);
    tracker_process_frame(&ctx, eapol_m1, sizeof(eapol_m1), 61000);
    assert(ctx.tracker.stas[0].valid && ctx.tracker.stas[0].random_mac);
    assert(ctx.tracker.stas[0].eapol_m1_pending);

    /* DFS NO_IR channel block check on ch 52 (5260MHz) with a ch-52 BSSID */
    uint8_t bssid_dfs[6] = { 0x64, 0x66, 0xb3, 0x52, 0x52, 0x52 };
    ctx.channel = 52; ctx.freq_mhz = 5260;
    assert(inject_deauth(&ctx, bssid_dfs, sta, 52, true, true, &pmf_w, err, sizeof(err)) == -EPERM);
    /* Verify AP channel mismatch guard explicitly */
    assert(inject_deauth(&ctx, bssid, sta, 52, true, true, &pmf_w, err, sizeof(err)) == -EINVAL);

    slab_pool_destroy(&ctx.pool);
    printf("PASS: test_ieee80211_and_inject (WPA3/PMF, Reason filter, Auto-Latch, Deauth 4-layer guards)\n");
}

int main(void) {
    test_slab_pool();
    test_ieee80211_and_inject();
    printf("ALL UNIT TESTS PASSED!\n");
    return 0;
}
