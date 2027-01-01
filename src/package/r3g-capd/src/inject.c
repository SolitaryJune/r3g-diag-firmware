#include "r3g_capd.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <linux/if_packet.h>

/*
 * 12-byte Radiotap TX header WITH IEEE80211_RADIOTAP_RATE (bit 2) + TX_FLAGS (bit 15).
 * CRITICAL FOR MT7603E / Linux 6.1 mac80211:
 *   Setting RATE populates info->control.rates[0].count = 1 (fixed_rate = true),
 *   so mt7603_fill_txs() takes `if (fixed_rate && !probe) goto out;` and NEVER
 *   dereferences NULL/uninitialized sta->rate_set_tsf on monitor TX!
 *   Byte 8: 0x02 = 1 Mbps (2.4GHz), 0x0c = 6 Mbps (5GHz); Byte 9: pad; Bytes 10..11: 0x0018 (NOACK|NOSEQ)
 */
static void build_radiotap_tx(const r3g_ctx_t *ctx, uint8_t out[12]) {
    out[0]  = 0x00; out[1]  = 0x00; /* version, pad */
    out[2]  = 0x0c; out[3]  = 0x00; /* it_len = 12 */
    out[4]  = 0x04; out[5]  = 0x80; out[6] = 0x00; out[7] = 0x00; /* RATE | TX_FLAGS */
    out[8]  = (ctx->freq_mhz >= 3000) ? 0x0c : 0x02; /* 6Mbps (5G) or 1Mbps (2.4G) */
    out[9]  = 0x00; /* alignment pad */
    out[10] = 0x18; out[11] = 0x00; /* IEEE80211_RADIOTAP_F_TX_NOACK | NOSEQ */
}

static int send_raw_frame(r3g_ctx_t *ctx, const uint8_t *frame, size_t len) {
    if (ctx->mon_fd < 0 || ctx->mon_ifindex <= 0) return -ENODEV;
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_ifindex  = ctx->mon_ifindex;

    pthread_mutex_lock(&ctx->mon_tx_lock);
    ssize_t n = sendto(ctx->mon_fd, frame, len, 0, (struct sockaddr *)&sll, sizeof(sll));
    int saved_err = errno;
    pthread_mutex_unlock(&ctx->mon_tx_lock);
    return (n == (ssize_t)len) ? 0 : -(saved_err ? saved_err : EIO);
}

static bool verify_tx_channel_allowed(r3g_ctx_t *ctx, char *err_buf, size_t err_len) {
    if (ctx->channel == 0 || ctx->freq_mhz == 0) {
        snprintf(err_buf, err_len, "未锁定监听信道，请先锁定目标 Wi-Fi 信道");
        return false;
    }
    bool is_dfs = false, no_ir = false, disabled = false;
    if (nl_check_freq_flags(ctx->ifname, ctx->freq_mhz, &is_dfs, &no_ir, &disabled) == 0) {
        ctx->cur_is_dfs = is_dfs;
        ctx->cur_no_ir  = no_ir;
        if (disabled || no_ir) {
            snprintf(err_buf, err_len, "第 %u 信道 (%uMHz) 受雷达/法规限制，禁止主动发包",
                     ctx->channel, ctx->freq_mhz);
            return false;
        }
    }
    return true;
}

int inject_probe_req(r3g_ctx_t *ctx, const uint8_t bssid[6], const char *ssid,
                     uint8_t count, char *err_buf, size_t err_len) {
    if (!bssid || mac_is_zero(bssid) || mac_is_multicast(bssid)) {
        snprintf(err_buf, err_len, "请输入有效的单播路由器地址（不能用广播/组播地址）");
        return -EINVAL;
    }
    if (atomic_load(&ctx->scanning)) {
        snprintf(err_buf, err_len, "正在扫描信道，请等几秒扫完后再发包");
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
    build_radiotap_tx(ctx, buf + pos);
    pos += 12;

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
            snprintf(err_buf, err_len, "发包失败: %s", strerror(-rc));
            return rc;
        }
        if (i + 1 < count) usleep(10000);
    }
    return 0;
}

int inject_deauth(r3g_ctx_t *ctx, const uint8_t bssid[6], const uint8_t sta[6],
                  uint16_t target_channel, bool authorized, bool expert_mode,
                  bool *pmf_warn, char *err_buf, size_t err_len) {
    (void)expert_mode; /* Scan-table whitelist removed: unicast target allowed by default */
    if (pmf_warn) *pmf_warn = false;

    /* 1) Hard-block broadcast / multicast / zero MAC */
    if (!bssid || !sta ||
        mac_is_zero(bssid) || mac_is_multicast(bssid) ||
        mac_is_zero(sta)   || mac_is_multicast(sta) ||
        memcmp(bssid, sta, 6) == 0) {
        snprintf(err_buf, err_len, "已拦截：必须填写不同的单播路由器地址与设备地址（严禁广播/组播）");
        return -EINVAL;
    }

    /* 2) Explicit authorization required */
    if (!authorized) {
        snprintf(err_buf, err_len, "已拦截：请先勾选“我确认这台设备是我自己的（或已获授权）”");
        return -EPERM;
    }

    if (atomic_load(&ctx->scanning)) {
        snprintf(err_buf, err_len, "正在扫描信道，请等扫描完成后再触发");
        return -EBUSY;
    }

    uint64_t now = mono_ms();
    if (ctx->last_deauth_ms > 0 && now < ctx->last_deauth_ms + 5000ULL) {
        snprintf(err_buf, err_len, "操作太频繁，请间隔 5 秒后再试");
        return -EAGAIN;
    }

    /* 3) Current monitor channel match */
    if (target_channel > 0 && ctx->channel != target_channel) {
        snprintf(err_buf, err_len, "信道不一致：当前监听在第 %u 信道，目标在第 %u 信道",
                 ctx->channel, target_channel);
        return -EINVAL;
    }

    /* Check scan table (if observed) for AP channel mismatch & WPA3/PMF advisory */
    bool ap_found = false;
    pmf_mode_t ap_pmf = PMF_NONE;
    uint16_t ap_ch = 0;

    pthread_mutex_lock(&ctx->tracker.lock);
    for (int i = 0; i < MAX_APS; i++) {
        if (ctx->tracker.aps[i].valid && memcmp(ctx->tracker.aps[i].bssid, bssid, 6) == 0) {
            ap_found = true;
            ap_pmf   = ctx->tracker.aps[i].pmf;
            ap_ch    = ctx->tracker.aps[i].channel;
            break;
        }
    }
    pthread_mutex_unlock(&ctx->tracker.lock);

    if (ap_found && ap_ch > 0 && ctx->channel != ap_ch) {
        snprintf(err_buf, err_len, "信道不一致：当前在第 %u 信道，但该路由器实际在第 %u 信道",
                 ctx->channel, ap_ch);
        return -EINVAL;
    }

    /* 4) DFS NO_IR block + WPA3/PMF advisory */
    if (!verify_tx_channel_allowed(ctx, err_buf, err_len)) return -EPERM;
    if (pmf_warn && ap_pmf == PMF_REQUIRED) *pmf_warn = true;

    uint8_t rt_tx[12];
    build_radiotap_tx(ctx, rt_tx);
    uint8_t f_ap2sta[12 + 26];
    uint8_t f_sta2ap[12 + 26];
    size_t rt_len = 12;

    memcpy(f_ap2sta, rt_tx, rt_len);
    uint8_t *m1 = f_ap2sta + rt_len;
    m1[0] = 0xc0; m1[1] = 0x00; m1[2] = 0x3a; m1[3] = 0x01;
    memcpy(m1 + 4, sta, 6); memcpy(m1 + 10, bssid, 6); memcpy(m1 + 16, bssid, 6);
    m1[22] = 0x00; m1[23] = 0x00; m1[24] = 0x07; m1[25] = 0x00;

    memcpy(f_sta2ap, rt_tx, rt_len);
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
            snprintf(err_buf, err_len, "发包失败: %s", strerror(-rc));
            return rc;
        }
        (void)send_raw_frame(ctx, f_sta2ap, sizeof(f_sta2ap));
        if (i < 2) usleep(10000);
    }

    ctx->last_deauth_ms = mono_ms();
    return 0;
}
