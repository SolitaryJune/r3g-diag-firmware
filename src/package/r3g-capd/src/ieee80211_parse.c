#include "r3g_capd.h"

#include <string.h>
#include <stdio.h>

const char *pmf_mode_str(pmf_mode_t m) {
    switch (m) {
    case PMF_OPTIONAL: return "optional";
    case PMF_REQUIRED: return "required";
    default:           return "none";
    }
}

const char *sec_mode_str(sec_mode_t s) {
    switch (s) {
    case SEC_WEP:       return "WEP";
    case SEC_WPA:       return "WPA";
    case SEC_WPA2:      return "WPA2";
    case SEC_WPA3:      return "WPA3";
    case SEC_WPA2_WPA3: return "WPA2/WPA3";
    default:            return "OPEN";
    }
}

const char *cap_mode_str(cap_mode_t m) {
    switch (m) {
    case CAP_MODE_HEADER:  return "header";
    case CAP_MODE_SNAP256: return "snap256";
    case CAP_MODE_FULL:    return "full";
    default:               return "diag";
    }
}

const char *latch_type_str(latch_event_type_t t) {
    switch (t) {
    case LATCH_EVT_DEAUTH:     return "deauth_disassoc";
    case LATCH_EVT_AUTH_ASSOC: return "auth_assoc_fail";
    case LATCH_EVT_EAPOL_FAIL: return "eapol_fail";
    case LATCH_EVT_ROAM_RSSI:  return "roam_rssi_drop";
    case LATCH_EVT_CONGESTION: return "congestion_drop";
    case LATCH_EVT_MANUAL:     return "manual_snapshot";
    case LATCH_EVT_DEAUTH_TRG: return "active_deauth_trace";
    default:                   return "unknown";
    }
}

const char *reason_code_str(uint16_t code) {
    switch (code) {
    case 1:  return "Unspecified";
    case 2:  return "Prev Auth invalid";
    case 3:  return "STA leaving (benign)";
    case 4:  return "Inactivity timeout";
    case 5:  return "AP overloaded";
    case 6:  return "Class 2 from nonauth STA";
    case 7:  return "Class 3 from nonassoc STA";
    case 8:  return "Disassoc STA leaving (benign)";
    case 14: return "MIC failure";
    case 15: return "4-Way handshake timeout";
    case 16: return "Group key timeout";
    case 23: return "802.1X auth failed";
    default: return "Other reason";
    }
}

void tracker_init(diag_tracker_t *t) {
    memset(t, 0, sizeof(*t));
    pthread_mutex_init(&t->lock, NULL);
    t->latch_enabled = true;
    t->ignore_benign_reason = true;
    t->last_probe_rtt_us = -1;
}

void tracker_reset_scan(diag_tracker_t *t) {
    pthread_mutex_lock(&t->lock);
    memset(t->aps, 0, sizeof(t->aps));
    memset(t->stas, 0, sizeof(t->stas));
    pthread_mutex_unlock(&t->lock);
}

typedef struct {
    uint16_t rt_len;
    uint16_t freq_mhz;
    int8_t   rssi;
    int8_t   noise;
    bool     has_rssi;
    bool     has_noise;
    bool     bad_fcs;
} radiotap_info_t;

static inline uint32_t align_up(uint32_t off, uint32_t align) {
    return (off + align - 1U) & ~(align - 1U);
}

static bool parse_radiotap(const uint8_t *pkt, uint32_t len, radiotap_info_t *out) {
    memset(out, 0, sizeof(*out));
    if (len < 8 || pkt[0] != 0) return false;
    uint16_t rt_len = get_le16(pkt + 2);
    if (rt_len < 8 || rt_len > len) return false;
    out->rt_len = rt_len;

    uint32_t p0 = get_le32(pkt + 4);
    uint32_t off = 8;
    uint32_t p = p0;
    while ((p & (1U << 31)) != 0) {
        if (off + 4 > rt_len) return false;
        p = get_le32(pkt + off);
        off += 4;
    }

    if (p0 & (1U << 0)) { off = align_up(off, 8); off += 8; }
    if (p0 & (1U << 1)) {
        if (off + 1 > rt_len) return true;
        if (pkt[off] & 0x40) out->bad_fcs = true;
        off += 1;
    }
    if (p0 & (1U << 2)) { off += 1; }
    if (p0 & (1U << 3)) {
        off = align_up(off, 2);
        if (off + 4 > rt_len) return true;
        out->freq_mhz = get_le16(pkt + off);
        off += 4;
    }
    if (p0 & (1U << 4)) { off = align_up(off, 2); off += 2; }
    if (p0 & (1U << 5)) {
        if (off + 1 > rt_len) return true;
        out->rssi = (int8_t)pkt[off];
        out->has_rssi = true;
        off += 1;
    }
    if (p0 & (1U << 6)) {
        if (off + 1 > rt_len) return true;
        out->noise = (int8_t)pkt[off];
        out->has_noise = true;
        off += 1;
    }
    return true;
}

static bool cooldown_allow_locked(diag_tracker_t *t, latch_event_type_t type,
                                  const uint8_t mac[6], uint64_t now_ms) {
    for (int i = 0; i < MAX_COOLDOWN_SLOTS; i++) {
        cooldown_entry_t *c = &t->cooldowns[i];
        if (c->type == type && memcmp(c->mac, mac, 6) == 0) {
            if (now_ms < c->last_ms + 30000ULL) return false;
            c->last_ms = now_ms;
            return true;
        }
    }
    cooldown_entry_t *c = &t->cooldowns[t->cooldown_idx % MAX_COOLDOWN_SLOTS];
    t->cooldown_idx++;
    c->type = type;
    memcpy(c->mac, mac, 6);
    c->last_ms = now_ms;
    return true;
}

static bool matches_target_locked(diag_tracker_t *t, const uint8_t bssid[6], const uint8_t sta[6]) {
    if (!t->filter_target_only) return true;
    if (t->has_target_sta && sta && memcmp(t->target_sta, sta, 6) == 0) return true;
    if (t->has_target_bssid && bssid && memcmp(t->target_bssid, bssid, 6) == 0) return true;
    return (!t->has_target_sta && !t->has_target_bssid);
}

static ap_entry_t *find_or_alloc_ap_locked(diag_tracker_t *t, const uint8_t bssid[6], uint64_t now_ms) {
    int free_idx = -1, oldest_idx = 0;
    uint64_t oldest_ms = UINT64_MAX;
    for (int i = 0; i < MAX_APS; i++) {
        if (t->aps[i].valid) {
            if (memcmp(t->aps[i].bssid, bssid, 6) == 0) return &t->aps[i];
            if (t->aps[i].last_seen_ms < oldest_ms) {
                oldest_ms = t->aps[i].last_seen_ms;
                oldest_idx = i;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    int slot = (free_idx >= 0) ? free_idx : oldest_idx;
    ap_entry_t *ap = &t->aps[slot];
    memset(ap, 0, sizeof(*ap));
    ap->valid = true;
    memcpy(ap->bssid, bssid, 6);
    ap->bw_mhz = 20;
    ap->noise = -95;
    ap->last_seen_ms = now_ms;
    return ap;
}

static sta_entry_t *find_or_alloc_sta_locked(diag_tracker_t *t, const uint8_t mac[6], uint64_t now_ms) {
    int free_idx = -1, oldest_idx = 0;
    uint64_t oldest_ms = UINT64_MAX;
    for (int i = 0; i < MAX_STAS; i++) {
        if (t->stas[i].valid) {
            if (memcmp(t->stas[i].mac, mac, 6) == 0) return &t->stas[i];
            if (t->stas[i].last_seen_ms < oldest_ms) {
                oldest_ms = t->stas[i].last_seen_ms;
                oldest_idx = i;
            }
        } else if (free_idx < 0) {
            free_idx = i;
        }
    }
    int slot = (free_idx >= 0) ? free_idx : oldest_idx;
    sta_entry_t *s = &t->stas[slot];
    memset(s, 0, sizeof(*s));
    s->valid = true;
    memcpy(s->mac, mac, 6);
    s->random_mac = mac_is_local_admin(mac);
    s->last_seen_ms = now_ms;
    return s;
}

static void parse_rsn_ie(const uint8_t *ie, uint8_t ie_len, ap_entry_t *ap) {
    if (ie_len < 8) return;
    uint32_t pos = 6;
    if (pos + 2 > ie_len) return;
    uint16_t pw_cnt = get_le16(ie + pos);
    pos += 2;
    if (pos + (uint32_t)pw_cnt * 4U > ie_len) return;
    pos += (uint32_t)pw_cnt * 4U;

    bool has_wpa2 = false, has_wpa3 = false;
    if (pos + 2 <= ie_len) {
        uint16_t akm_cnt = get_le16(ie + pos);
        pos += 2;
        for (uint16_t i = 0; i < akm_cnt && pos + 4 <= ie_len; i++, pos += 4) {
            if (ie[pos] == 0x00 && ie[pos+1] == 0x0f && ie[pos+2] == 0xac) {
                uint8_t suite = ie[pos+3];
                if (suite == 8 || suite == 9 || suite == 18 || suite == 24)
                    has_wpa3 = true;
                else
                    has_wpa2 = true;
            }
        }
    }

    if (has_wpa3 && has_wpa2)      ap->sec = SEC_WPA2_WPA3;
    else if (has_wpa3)             ap->sec = SEC_WPA3;
    else if (ap->sec < SEC_WPA2)   ap->sec = SEC_WPA2;

    if (pos + 2 <= ie_len) {
        uint16_t caps = get_le16(ie + pos);
        bool mfpr = (caps & (1U << 6)) != 0;
        bool mfpc = (caps & (1U << 7)) != 0;
        if (mfpr)      ap->pmf = PMF_REQUIRED;
        else if (mfpc) ap->pmf = PMF_OPTIONAL;
        else           ap->pmf = PMF_NONE;
    }
}

static void parse_beacon_ies(ap_entry_t *ap, const uint8_t *ies, uint32_t ies_len, uint16_t cap_info) {
    if ((cap_info & 0x0010U) && ap->sec == SEC_OPEN) ap->sec = SEC_WEP;

    uint32_t pos = 0;
    while (pos + 2 <= ies_len) {
        uint8_t id = ies[pos];
        uint8_t elen = ies[pos + 1];
        if (pos + 2 + elen > ies_len) break;
        const uint8_t *d = ies + pos + 2;

        if (id == 0) {
            if (elen == 0 || d[0] == 0) {
                if (ap->ssid[0] == 0) ap->hidden = true;
            } else {
                uint8_t cp = (elen > 32) ? 32 : elen;
                memcpy(ap->ssid, d, cp);
                ap->ssid[cp] = 0;
                ap->hidden = false;
            }
        } else if (id == 3 && elen >= 1) {
            ap->channel = d[0];
        } else if (id == 11 && elen >= 5) {
            ap->has_bss_load = true;
            ap->sta_count = get_le16(d);
            ap->chan_util_pct = (uint8_t)((d[2] * 100U) / 255U);
        } else if (id == 61 && elen >= 2) {
            if (ap->channel == 0) ap->channel = d[0];
            uint8_t sec_off = d[1] & 0x03;
            if ((sec_off == 1 || sec_off == 3) && ap->bw_mhz < 40) ap->bw_mhz = 40;
        } else if (id == 192 && elen >= 1) {
            if (d[0] >= 1) ap->bw_mhz = 80;
        } else if (id == 48) {
            parse_rsn_ie(d, elen, ap);
        } else if (id == 221 && elen >= 4) {
            if (d[0] == 0x00 && d[1] == 0x50 && d[2] == 0xf2 && d[3] == 0x01) {
                if (ap->sec < SEC_WPA) ap->sec = SEC_WPA;
            }
        }
        pos += 2 + elen;
    }
}

static void maybe_arm_latch(r3g_ctx_t *ctx, latch_event_type_t type,
                            uint16_t code, int8_t rssi,
                            const uint8_t bssid[6], const uint8_t sta[6],
                            const char *summary, uint64_t now_ms) {
    diag_tracker_t *t = &ctx->tracker;
    if (!t->latch_enabled || atomic_load(&ctx->scanning)) return;
    if (!matches_target_locked(t, bssid, sta)) return;

    const uint8_t zero[6] = { 0 };
    const uint8_t *key_mac = (sta && !mac_is_zero(sta)) ? sta : (bssid ? bssid : zero);
    if (!cooldown_allow_locked(t, type, key_mac, now_ms)) return;

    pthread_mutex_unlock(&t->lock);
    slab_pool_arm_latch(&ctx->pool, type, 20000U, 10000U,
                        ctx->channel, ctx->bw_mhz, code, rssi,
                        bssid, sta, summary, now_ms);
    pthread_mutex_lock(&t->lock);
}

void tracker_process_frame(r3g_ctx_t *ctx, const uint8_t *pkt, uint32_t len, uint64_t now_ms) {
    radiotap_info_t rt;
    if (!parse_radiotap(pkt, len, &rt) || rt.bad_fcs) return;

    uint32_t off = rt.rt_len;
    if (off + 24 > len) return;
    const uint8_t *mac = pkt + off;
    uint8_t fc0 = mac[0], fc1 = mac[1];
    uint8_t ftype = (fc0 >> 2) & 0x03;
    uint8_t subtype = (fc0 >> 4) & 0x0f;
    bool protected_bit = (fc1 & 0x40) != 0;

    if (ftype == 1) return;

    const uint8_t *addr1 = mac + 4;
    const uint8_t *addr2 = mac + 10;
    const uint8_t *addr3 = mac + 16;

    diag_tracker_t *t = &ctx->tracker;
    pthread_mutex_lock(&t->lock);

    if (ftype == 0) {
        const uint8_t *bssid = addr3;
        if ((subtype == 8 || subtype == 5) && off + 36 <= len) {
            if (subtype == 5 && t->probe_wait && memcmp(bssid, t->probe_bssid, 6) == 0) {
                uint64_t now_us = mono_us();
                if (now_us >= t->probe_tx_us)
                    t->last_probe_rtt_us = (int64_t)(now_us - t->probe_tx_us);
                t->probe_wait = false;
            }
            ap_entry_t *ap = find_or_alloc_ap_locked(t, bssid, now_ms);
            if (rt.has_rssi)  ap->rssi = rt.rssi;
            if (rt.has_noise) ap->noise = rt.noise;
            if (rt.freq_mhz > 0) {
                ap->freq_mhz = rt.freq_mhz;
                uint16_t ch = nl_freq_to_channel(rt.freq_mhz);
                if (ch > 0) ap->channel = ch;
            } else if (ctx->channel > 0 && ap->channel == 0) {
                ap->channel = ctx->channel;
                ap->freq_mhz = ctx->freq_mhz;
            }
            ap->is_dfs = (ap->channel >= 52 && ap->channel <= 144);
            ap->last_seen_ms = now_ms;
            ap->beacon_count++;
            parse_beacon_ies(ap, pkt + off + 36, len - (off + 36), get_le16(pkt + off + 34));
        } else if ((subtype == 12 || subtype == 10) && off + 26 <= len) {
            uint16_t reason = get_le16(pkt + off + 24);
            const uint8_t *sta = (memcmp(addr1, bssid, 6) == 0) ? addr2 : addr1;
            if (!t->ignore_benign_reason || (reason != 3 && reason != 8)) {
                char msg[128];
                snprintf(msg, sizeof(msg), "%s reason=%u (%s)",
                         (subtype == 12) ? "Deauth" : "Disassoc",
                         reason, reason_code_str(reason));
                maybe_arm_latch(ctx, LATCH_EVT_DEAUTH, reason, rt.has_rssi ? rt.rssi : 0,
                                bssid, sta, msg, now_ms);
            }
        } else if (subtype == 11 && off + 30 <= len) {
            uint16_t seq    = get_le16(pkt + off + 26);
            uint16_t status = get_le16(pkt + off + 28);
            const uint8_t *sta = (memcmp(addr1, bssid, 6) == 0) ? addr2 : addr1;
            if (!mac_is_multicast(sta)) {
                sta_entry_t *s = find_or_alloc_sta_locked(t, sta, now_ms);
                memcpy(s->bssid, bssid, 6);
                s->last_seen_ms = now_ms;
                if (memcmp(addr1, bssid, 6) == 0 && seq == 1) {
                    if (now_ms > s->auth_win_ms + 3000ULL) {
                        s->auth_win_ms = now_ms;
                        s->auth_req_cnt = 1;
                    } else if (++s->auth_req_cnt >= 3) {
                        maybe_arm_latch(ctx, LATCH_EVT_AUTH_ASSOC, 0, rt.has_rssi ? rt.rssi : 0,
                                        bssid, sta, "Auth retry storm (>=3 in 3s)", now_ms);
                        s->auth_req_cnt = 0;
                    }
                } else if (status != 0) {
                    char msg[128];
                    snprintf(msg, sizeof(msg), "Auth failed status=%u", status);
                    maybe_arm_latch(ctx, LATCH_EVT_AUTH_ASSOC, status, rt.has_rssi ? rt.rssi : 0,
                                    bssid, sta, msg, now_ms);
                } else {
                    s->auth_req_cnt = 0;
                }
            }
        } else if (subtype <= 3 && off + 28 <= len) {
            const uint8_t *sta = (subtype == 0 || subtype == 2) ? addr2 : addr1;
            if (!mac_is_multicast(sta)) {
                sta_entry_t *s = find_or_alloc_sta_locked(t, sta, now_ms);
                if (subtype == 2 && !mac_is_zero(s->bssid) && memcmp(s->bssid, bssid, 6) != 0) {
                    maybe_arm_latch(ctx, LATCH_EVT_ROAM_RSSI, 0, rt.has_rssi ? rt.rssi : 0,
                                    bssid, sta, "Same-channel Reassoc BSSID roam", now_ms);
                }
                memcpy(s->bssid, bssid, 6);
                s->last_seen_ms = now_ms;
                if (subtype == 0 || subtype == 2) {
                    if (now_ms > s->assoc_win_ms + 3000ULL) {
                        s->assoc_win_ms = now_ms;
                        s->assoc_req_cnt = 1;
                    } else if (++s->assoc_req_cnt >= 3) {
                        maybe_arm_latch(ctx, LATCH_EVT_AUTH_ASSOC, 0, rt.has_rssi ? rt.rssi : 0,
                                        bssid, sta, "Assoc retry storm (>=3 in 3s)", now_ms);
                        s->assoc_req_cnt = 0;
                    }
                } else if (off + 30 <= len) {
                    uint16_t status = get_le16(pkt + off + 26);
                    if (status != 0) {
                        char msg[128];
                        snprintf(msg, sizeof(msg), "Assoc/Reassoc rejected status=%u", status);
                        maybe_arm_latch(ctx, LATCH_EVT_AUTH_ASSOC, status, rt.has_rssi ? rt.rssi : 0,
                                        bssid, sta, msg, now_ms);
                    } else {
                        s->assoc_req_cnt = 0;
                    }
                }
            }
        }
    } else if (ftype == 2) {
        uint8_t ds = fc1 & 0x03;
        const uint8_t *bssid = NULL, *sta = NULL;
        bool from_sta = false;
        if (ds == 0x01)      { bssid = addr1; sta = addr2; from_sta = true; }
        else if (ds == 0x02) { bssid = addr2; sta = addr1; from_sta = false; }

        if (bssid && sta && !mac_is_multicast(sta) && !mac_is_multicast(bssid)) {
            sta_entry_t *s = find_or_alloc_sta_locked(t, sta, now_ms);
            memcpy(s->bssid, bssid, 6);
            s->last_seen_ms = now_ms;
            s->pkt_count++;

            if (t->has_target_sta && memcmp(t->target_sta, sta, 6) == 0) {
                t->target_sta_last_ms = now_ms;
                t->target_sta_silence_alerted = false;
            }

            if (from_sta && rt.has_rssi) {
                s->rssi = rt.rssi;
                if (s->rssi_ewma_x8 == 0) {
                    s->rssi_ewma_x8 = (int16_t)rt.rssi * 8;
                    s->rssi_ref_3s = rt.rssi;
                    s->rssi_ref_ms = now_ms;
                } else {
                    s->rssi_ewma_x8 = (int16_t)((s->rssi_ewma_x8 * 7 + (int16_t)rt.rssi * 8) / 8);
                    int8_t ewma = (int8_t)(s->rssi_ewma_x8 / 8);
                    if (now_ms >= s->rssi_ref_ms + 3000ULL) {
                        if (s->rssi_ref_3s - ewma >= 15) {
                            char msg[128];
                            snprintf(msg, sizeof(msg), "STA RSSI sudden drop %d -> %d dBm",
                                     (int)s->rssi_ref_3s, (int)ewma);
                            maybe_arm_latch(ctx, LATCH_EVT_ROAM_RSSI, (uint16_t)(s->rssi_ref_3s - ewma),
                                            ewma, bssid, sta, msg, now_ms);
                        }
                        s->rssi_ref_3s = ewma;
                        s->rssi_ref_ms = now_ms;
                    }
                }
            }

            if (!protected_bit) {
                uint32_t hdr_len = 24;
                if (subtype & 0x08) hdr_len += 2;
                if (ds == 0x03)     hdr_len += 6;
                if (off + hdr_len + 15 <= len) {
                    const uint8_t *llc = pkt + off + hdr_len;
                    if (llc[0] == 0xaa && llc[1] == 0xaa && llc[2] == 0x03 &&
                        llc[6] == 0x88 && llc[7] == 0x8e) {
                        const uint8_t *eapol = llc + 8;
                        if (eapol[1] == 3) {
                            uint16_t kinfo = get_be16(eapol + 5);
                            bool mic     = (kinfo & 0x0100U) != 0;
                            bool ack     = (kinfo & 0x0080U) != 0;
                            bool install = (kinfo & 0x0040U) != 0;
                            bool secure  = (kinfo & 0x0200U) != 0;

                            if (ack && !mic) {
                                if (!s->eapol_m1_pending) {
                                    s->eapol_m1_pending = true;
                                    s->eapol_m1_ms = now_ms;
                                    s->eapol_m1_cnt = 1;
                                    s->eapol_m3_cnt = 0;
                                } else if (++s->eapol_m1_cnt >= 3) {
                                    maybe_arm_latch(ctx, LATCH_EVT_EAPOL_FAIL, 1,
                                                    rt.has_rssi ? rt.rssi : 0, bssid, sta,
                                                    "EAPOL M1 retransmission >=3", now_ms);
                                    s->eapol_m1_cnt = 0;
                                }
                            } else if (ack && mic && install) {
                                if (++s->eapol_m3_cnt >= 3) {
                                    maybe_arm_latch(ctx, LATCH_EVT_EAPOL_FAIL, 3,
                                                    rt.has_rssi ? rt.rssi : 0, bssid, sta,
                                                    "EAPOL M3 retransmission >=3", now_ms);
                                    s->eapol_m3_cnt = 0;
                                }
                            } else if (!ack && mic && secure) {
                                s->eapol_m1_pending = false;
                                s->eapol_m1_cnt = 0;
                                s->eapol_m3_cnt = 0;
                            }
                        }
                    }
                }
            }
        }
    }

    pthread_mutex_unlock(&t->lock);
}

void tracker_tick_1s(r3g_ctx_t *ctx, uint64_t now_ms) {
    diag_tracker_t *t = &ctx->tracker;
    pthread_mutex_lock(&t->lock);

    for (int i = 0; i < MAX_STAS; i++) {
        sta_entry_t *s = &t->stas[i];
        if (s->valid && s->eapol_m1_pending && now_ms > s->eapol_m1_ms + 5000ULL) {
            s->eapol_m1_pending = false;
            maybe_arm_latch(ctx, LATCH_EVT_EAPOL_FAIL, 15, s->rssi,
                            s->bssid, s->mac, "EAPOL 4-Way timeout (>5s after M1)", now_ms);
        }
    }

    if (t->has_target_sta && t->target_sta_last_ms > 0 && !t->target_sta_silence_alerted &&
        now_ms > t->target_sta_last_ms + 5000ULL) {
        t->target_sta_silence_alerted = true;
        maybe_arm_latch(ctx, LATCH_EVT_ROAM_RSSI, 0, 0,
                        t->has_target_bssid ? t->target_bssid : NULL,
                        t->target_sta,
                        "Target STA silent >5s (disconnect or off-channel roam)", now_ms);
    }

    if (ctx->chan_busy_pct > 80) {
        if (++t->high_busy_streak >= 3) {
            char msg[128];
            snprintf(msg, sizeof(msg), "Channel CCA congestion %d%% (>=3s)", ctx->chan_busy_pct);
            uint8_t zero[6] = { 0 };
            maybe_arm_latch(ctx, LATCH_EVT_CONGESTION, (uint16_t)ctx->chan_busy_pct, 0,
                            zero, zero, msg, now_ms);
            t->high_busy_streak = 0;
        }
    } else {
        t->high_busy_streak = 0;
    }

    uint64_t d_tp = (ctx->tp_drops > t->prev_tp_drops) ? (ctx->tp_drops - t->prev_tp_drops) : 0;
    uint64_t d_rx = (ctx->rx_dropped > t->prev_rx_dropped) ? (ctx->rx_dropped - t->prev_rx_dropped) : 0;
    t->prev_tp_drops = ctx->tp_drops;
    t->prev_rx_dropped = ctx->rx_dropped;
    if (d_tp >= 50 || d_rx >= 50) {
        char msg[128];
        snprintf(msg, sizeof(msg), "Capture drop spike: tp_drops+%llu rx_dropped+%llu",
                 (unsigned long long)d_tp, (unsigned long long)d_rx);
        uint8_t zero[6] = { 0 };
        maybe_arm_latch(ctx, LATCH_EVT_CONGESTION, (uint16_t)(d_tp + d_rx), 0,
                        zero, zero, msg, now_ms);
    }

    pthread_mutex_unlock(&t->lock);
}
