#include "r3g_capd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/if_arp.h>
#include <linux/if_packet.h>

/*
 * 12-byte Radiotap TX header WITH IEEE80211_RADIOTAP_RATE (bit 2) + TX_FLAGS (bit 15).
 *   Byte 8: 0x02 = 1 Mbps (2.4GHz), 0x0c = 6 Mbps (5GHz)
 *   Byte 9: alignment pad
 *   Bytes 10..11: 0x0018 = IEEE80211_RADIOTAP_F_TX_NOACK | NOSEQ
 */
static void build_radiotap_tx(const r3g_ctx_t *ctx, uint8_t out[12]) {
    out[0]  = 0x00; out[1]  = 0x00;
    out[2]  = 0x0c; out[3]  = 0x00;
    out[4]  = 0x04; out[5]  = 0x80; out[6] = 0x00; out[7] = 0x00;
    out[8]  = (ctx->freq_mhz >= 3000) ? 0x0c : 0x02;
    out[9]  = 0x00;
    out[10] = 0x18; out[11] = 0x00;
}

/*
 * OpenWrt 23.05.5 mt7603e (2.4GHz) kernel driver workaround:
 *   In OpenWrt 23.05.5 mt76 (commit 1e336a858), mt7603/init.c never calls
 *   mt76_wcid_init(&dev->global_sta.wcid), leaving tx_pending/tx_list NULL.
 *   Injecting on a pure monitor VIF (vif == NULL) hits mt7603_tx -> global_sta.wcid
 *   -> immediate kernel panic in __skb_queue_tail().
 *
 *   Workaround (zero kernel patch needed):
 *   ieee80211_monitor_start_xmit() matches any running non-monitor VIF on the same
 *   wiphy whose vif.addr == hdr->addr2 and routes TX through mvif->sta.wcid
 *   (which IS properly initialized via mt76_wcid_init() in mt7603_add_interface()).
 *   So on 2.4GHz (mt7603e), we briefly create a silent managed helper VIF "r3g_tx0"
 *   with MAC = addr2, bring it UP, transmit via mon0, wait 25ms for TX DMA drain,
 *   and delete "r3g_tx0". (5GHz mt76x2e uses initialized global_wcid directly.)
 */
static bool is_mt7603_24g(const r3g_ctx_t *ctx) {
    return (ctx->freq_mhz > 0 && ctx->freq_mhz < 3000);
}

static int mt7603_helper_vif_up(const char *mon_if, const uint8_t addr2[6]) {
    char phy_path[128], phy_name[32] = "phy0";
    snprintf(phy_path, sizeof(phy_path), "/sys/class/net/%s/phy80211/name", mon_if);
    FILE *fp = fopen(phy_path, "r");
    if (fp) {
        if (fgets(phy_name, sizeof(phy_name), fp)) {
            phy_name[strcspn(phy_name, "\r\n")] = '\0';
        }
        fclose(fp);
    }

    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "iw dev r3g_tx0 del >/dev/null 2>&1 || true; "
             "iw phy %s interface add r3g_tx0 type managed >/dev/null 2>&1",
             phy_name);
    if (system(cmd) != 0) return -EIO;

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -errno;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "r3g_tx0");
    ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
    memcpy(ifr.ifr_hwaddr.sa_data, addr2, 6);
    if (ioctl(s, SIOCSIFHWADDR, &ifr) < 0) {
        int e = -errno; close(s); return e;
    }

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "r3g_tx0");
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        int e = -errno; close(s); return e;
    }
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) {
        int e = -errno; close(s); return e;
    }
    close(s);
    usleep(5000);
    return 0;
}

static void mt7603_helper_vif_down(void) {
    usleep(30000); /* Allow mt76 tx_worker to drain mvif->sta.wcid cleanly */
    if (system("iw dev r3g_tx0 del >/dev/null 2>&1 || true") != 0) {}
}

static int send_raw_frames_with_sa(r3g_ctx_t *ctx, const uint8_t addr2[6],
                                   const uint8_t *frame, size_t len,
                                   size_t seq_off, uint8_t count) {
    if (ctx->mon_fd < 0 || ctx->mon_ifindex <= 0) return -ENODEV;

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family  = AF_PACKET;
    sll.sll_ifindex = ctx->mon_ifindex;

    uint8_t local_buf[256];
    if (len > sizeof(local_buf)) return -EINVAL;
    memcpy(local_buf, frame, len);

    pthread_mutex_lock(&ctx->mon_tx_lock);

    bool use_helper = is_mt7603_24g(ctx);
    if (use_helper) {
        int hrc = mt7603_helper_vif_up(ctx->ifname, addr2);
        if (hrc < 0) {
            pthread_mutex_unlock(&ctx->mon_tx_lock);
            return hrc;
        }
    }

    int rc = 0;
    for (uint8_t i = 0; i < count; i++) {
        uint16_t seq = (uint16_t)((i + 1U) << 4);
        local_buf[seq_off]     = (uint8_t)(seq & 0xff);
        local_buf[seq_off + 1] = (uint8_t)(seq >> 8);
        ssize_t n = sendto(ctx->mon_fd, local_buf, len, 0, (struct sockaddr *)&sll, sizeof(sll));
        if (n != (ssize_t)len) {
            rc = -(errno ? errno : EIO);
            break;
        }
        if (i + 1 < count) usleep(10000);
    }

    if (use_helper) {
        mt7603_helper_vif_down();
    }

    pthread_mutex_unlock(&ctx->mon_tx_lock);
    return rc;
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

    int rc = send_raw_frames_with_sa(ctx, src_mac, buf, pos, seq_off, count);
    if (rc < 0) {
        snprintf(err_buf, err_len, "发包失败: %s", strerror(-rc));
        return rc;
    }
    return 0;
}

int inject_deauth(r3g_ctx_t *ctx, const uint8_t bssid[6], const uint8_t sta[6],
                  uint16_t target_channel, bool authorized, bool expert_mode,
                  bool *pmf_warn, char *err_buf, size_t err_len) {
    (void)expert_mode;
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

    memcpy(f_ap2sta, rt_tx, 12);
    uint8_t *m1 = f_ap2sta + 12;
    m1[0] = 0xc0; m1[1] = 0x00; m1[2] = 0x3a; m1[3] = 0x01;
    memcpy(m1 + 4, sta, 6); memcpy(m1 + 10, bssid, 6); memcpy(m1 + 16, bssid, 6);
    m1[22] = 0x00; m1[23] = 0x00; m1[24] = 0x07; m1[25] = 0x00;

    memcpy(f_sta2ap, rt_tx, 12);
    uint8_t *m2 = f_sta2ap + 12;
    m2[0] = 0xc0; m2[1] = 0x00; m2[2] = 0x3a; m2[3] = 0x01;
    memcpy(m2 + 4, bssid, 6); memcpy(m2 + 10, sta, 6); memcpy(m2 + 16, bssid, 6);
    m2[22] = 0x00; m2[23] = 0x00; m2[24] = 0x07; m2[25] = 0x00;

    slab_pool_arm_latch(&ctx->pool, LATCH_EVT_DEAUTH_TRG, 5000U, 15000U,
                        ctx->channel, ctx->bw_mhz, 7, 0, bssid, sta,
                        (ap_pmf == PMF_REQUIRED)
                            ? "Controlled Deauth Trace (WPA3/PMF-Required Warning)"
                            : "Controlled Deauth Reconnect Trace",
                        now);

    /* Send 3 AP->STA frames (SA=bssid), then 3 STA->AP frames (SA=sta) */
    int rc = send_raw_frames_with_sa(ctx, bssid, f_ap2sta, sizeof(f_ap2sta), 12 + 22, 3);
    if (rc < 0) {
        snprintf(err_buf, err_len, "发包失败: %s", strerror(-rc));
        return rc;
    }
    (void)send_raw_frames_with_sa(ctx, sta, f_sta2ap, sizeof(f_sta2ap), 12 + 22, 3);

    ctx->last_deauth_ms = mono_ms();
    return 0;
}
