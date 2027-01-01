#include "r3g_capd.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <linux/if_packet.h>

static const uint8_t RADIOTAP_TX_NOACK[10] = {
    0x00, 0x00, 0x0a, 0x00,
    0x00, 0x80, 0x00, 0x00,
    0x08, 0x00
};

static int send_raw_frame(r3g_ctx_t *ctx, const uint8_t *frame, size_t len) {
    if (ctx->mon_fd < 0 || ctx->mon_ifindex <= 0) return -ENODEV;
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family  = AF_PACKET;
    sll.sll_ifindex = ctx->mon_ifindex;

    pthread_mutex_lock(&ctx->mon_tx_lock);
    ssize_t n = sendto(ctx->mon_fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll));
    int saved_err = errno;
    pthread_mutex_unlock(&ctx->mon_tx_lock);
    return (n == (ssize_t)len) ? 0 : -(saved_err ? saved_err : EIO);
}

static bool verify_tx_channel_allowed(r3g_ctx_t *ctx, char *err_buf, size_t err_len) {
    if (ctx->channel == 0 || ctx->freq_mhz == 0) {
        snprintf(err_buf, err_len, "Monitor channel not locked");
        return false;
    }
    bool is_dfs = false, no_ir = false, disabled = false;
    if (nl_check_freq_flags(ctx->ifname, ctx->freq_mhz, &is_dfs, &no_ir, &disabled) == 0) {
        ctx->cur_is_dfs = is_dfs;
        ctx->cur_no_ir  = no_ir;
        if (disabled || no_ir) {
            snprintf(err_buf, err_len, "TX blocked on ch %u (%uMHz): regulatory %s%s",
                     ctx->channel, ctx->freq_mhz,
                     is_dfs ? "DFS/" : "", disabled ? "DISABLED" : "NO_IR");
            return false;
        }
    }
    return true;
}

int inject_probe_req(r3g_ctx_t *ctx, const uint8_t bssid[6], const char *ssid,
                     uint8_t count, char *err_buf, size_t err_len) {
    if (!bssid || mac_is_zero(bssid) || mac_is_multicast(bssid)) {
        snprintf(err_buf, err_len, "Probe requires valid unicast BSSID");
        return -EINVAL;
    }
    if (atomic_load(&ctx->scanning)) {
        snprintf(err_buf, err_len, "Cannot inject while channel scan is active");
        return -EBUSY;
    }
    if (!verify_tx_channel_allowed(ctx, err_buf, err_len)) return -EPERM;
    if (count == 0) count = 1;
    if (count > 5)  count = 5;

    size_t ssid_len = ssid ? strlen(ssid) : 0;
    if (ssid_len > 32) ssid_len = 32;

    const uint8_t src_mac[6] = { 0x02, 0x52, 0x33, 0x47, 0x00, 0x01 };
    const uint8_t rates_ie[] = { 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24 };

    uint8_t buf[128];
    size_t pos = 0;
    memcpy(buf + pos, RADIOTAP_TX_NOACK, sizeof(RADIOTAP_TX_NOACK));
    pos += sizeof(RADIOTAP_TX_NOACK);

    buf[pos++] = 0x40; buf[pos++] = 0x00;
    buf[pos++] = 0x00; buf[pos++] = 0x00;
    memcpy(buf + pos, bssid, 6);   pos += 6;
    memcpy(buf + pos, src_mac, 6); pos += 6;
    memcpy(buf + pos, bssid, 6);   pos += 6;
    size_t seq_off = pos;
    buf[pos++] = 0x00; buf[pos++] = 0x00;

    buf[pos++] = 0x00;
    buf[pos++] = (uint8_t)ssid_len;
    if (ssid_len > 0) { memcpy(buf + pos, ssid, ssid_len); pos += ssid_len; }
    memcpy(buf + pos, rates_ie, sizeof(rates_ie));
    pos += sizeof(rates_ie);

    pthread_mutex_lock(&ctx->tracker.lock);
    memcpy(ctx->tracker.probe_bssid, bssid, 6);
    ctx->tracker.probe_tx_us = mono_us();
    ctx->tracker.last_probe_rtt_us = -1;
    ctx->tracker.probe_wait = true;
    pthread_mutex_unlock(&ctx->tracker.lock);

    for (uint8_t i = 0; i < count; i++) {
        uint16_t seq = (uint16_t)((i + 1U) << 4);
        buf[seq_off]     = (uint8_t)(seq & 0xff);
        buf[seq_off + 1] = (uint8_t)(seq >> 8);
        int rc = send_raw_frame(ctx, buf, pos);
        if (rc < 0) {
            snprintf(err_buf, err_len, "AF_PACKET TX failed: %s", strerror(-rc));
            return rc;
        }
        if (i + 1 < count) usleep(10000);
    }
    return 0;
}

int inject_deauth(r3g_ctx_t *ctx, const uint8_t bssid[6], const uint8_t sta[6],
                  uint16_t target_channel, bool authorized, bool expert_mode,
                  bool *pmf_warn, char *err_buf, size_t err_len) {
    if (pmf_warn) *pmf_warn = false;

    /* 1) Hard-block broadcast / multicast / zero MAC */
    if (!bssid || !sta ||
        mac_is_zero(bssid) || mac_is_multicast(bssid) ||
        mac_is_zero(sta)   || mac_is_multicast(sta) ||
        memcmp(bssid, sta, 6) == 0) {
        snprintf(err_buf, err_len, "Blocked: distinct unicast BSSID & STA required (broadcast/multicast forbidden)");
        return -EINVAL;
    }

    /* 2) Explicit authorization required (even in expert mode) */
    if (!authorized) {
        snprintf(err_buf, err_len, "Blocked: ownership/authorization confirmation checkbox required");
        return -EPERM;
    }

    if (atomic_load(&ctx->scanning)) {
        snprintf(err_buf, err_len, "Blocked: channel scan in progress");
        return -EBUSY;
    }

    uint64_t now = mono_ms();
    if (ctx->last_deauth_ms > 0 && now < ctx->last_deauth_ms + 5000ULL) {
        snprintf(err_buf, err_len, "Rate limited: wait 5s between triggers");
        return -EAGAIN;
    }

    /* 3) Current monitor channel match */
    if (target_channel > 0 && ctx->channel != target_channel) {
        snprintf(err_buf, err_len, "Blocked: channel mismatch (mon on ch %u, target ch %u)",
                 ctx->channel, target_channel);
        return -EINVAL;
    }

    bool ap_found = false, sta_found = false;
    pmf_mode_t ap_pmf = PMF_NONE;
    uint16_t ap_ch = 0;

    pthread_mutex_lock(&ctx->tracker.lock);
    for (int i = 0; i < MAX_APS; i++) {
        if (ctx->tracker.aps[i].valid && memcmp(ctx->tracker.aps[i].bssid, bssid, 6) == 0) {
            ap_found = true; ap_pmf = ctx->tracker.aps[i].pmf; ap_ch = ctx->tracker.aps[i].channel;
            break;
        }
    }
    for (int i = 0; i < MAX_STAS; i++) {
        if (ctx->tracker.stas[i].valid &&
            memcmp(ctx->tracker.stas[i].mac, sta, 6) == 0 &&
            memcmp(ctx->tracker.stas[i].bssid, bssid, 6) == 0) {
            sta_found = true;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->tracker.lock);

    if (ap_found && ap_ch > 0 && ctx->channel != ap_ch) {
        snprintf(err_buf, err_len, "Blocked: mon on ch %u, AP observed on ch %u", ctx->channel, ap_ch);
        return -EINVAL;
    }
    if (!expert_mode && (!ap_found || !sta_found)) {
        snprintf(err_buf, err_len, "Blocked: target not in scan whitelist (enable Expert Mode for sleeping STA)");
        return -EACCES;
    }

    /* 4) DFS NO_IR block + WPA3/PMF advisory */
    if (!verify_tx_channel_allowed(ctx, err_buf, err_len)) return -EPERM;
    if (pmf_warn && ap_pmf == PMF_REQUIRED) *pmf_warn = true;

    uint8_t f_ap2sta[sizeof(RADIOTAP_TX_NOACK) + 26];
    uint8_t f_sta2ap[sizeof(RADIOTAP_TX_NOACK) + 26];
    size_t rt_len = sizeof(RADIOTAP_TX_NOACK);

    memcpy(f_ap2sta, RADIOTAP_TX_NOACK, rt_len);
    uint8_t *m1 = f_ap2sta + rt_len;
    m1[0] = 0xc0; m1[1] = 0x00; m1[2] = 0x3a; m1[3] = 0x01;
    memcpy(m1 + 4, sta, 6); memcpy(m1 + 10, bssid, 6); memcpy(m1 + 16, bssid, 6);
    m1[22] = 0x00; m1[23] = 0x00; m1[24] = 0x07; m1[25] = 0x00;

    memcpy(f_sta2ap, RADIOTAP_TX_NOACK, rt_len);
    uint8_t *m2 = f_sta2ap + rt_len;
    m2[0] = 0xc0; m2[1] = 0x00; m2[2] = 0x3a; m2[3] = 0x01;
    memcpy(m2 + 4, bssid, 6); memcpy(m2 + 10, sta, 6); memcpy(m2 + 16, bssid, 6);
    m2[22] = 0x00; m2[23] = 0x00; m2[24] = 0x07; m2[25] = 0x00;

    slab_pool_arm_latch(&ctx->pool, LATCH_EVT_DEAUTH_TRG, 5000U, 15000U,
                        ctx->channel, ctx->bw_mhz, 7, 0, bssid, sta,
                        (ap_pmf == PMF_REQUIRED)
                            ? "Controlled Deauth Trace (WPA3/PMF-Required Warning)"
                            : "Controlled Deauth Reconnect Trace",
                        now);

    for (uint8_t i = 0; i < 3; i++) {
        uint16_t seq = (uint16_t)((i + 1U) << 4);
        m1[22] = m2[22] = (uint8_t)(seq & 0xff);
        m1[23] = m2[23] = (uint8_t)(seq >> 8);
        int rc = send_raw_frame(ctx, f_ap2sta, sizeof(f_ap2sta));
        if (rc < 0) {
            snprintf(err_buf, err_len, "TX failed: %s", strerror(-rc));
            return rc;
        }
        (void)send_raw_frame(ctx, f_sta2ap, sizeof(f_sta2ap));
        if (i < 2) usleep(10000);
    }

    ctx->last_deauth_ms = mono_ms();
    return 0;
}
