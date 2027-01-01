#include "r3g_capd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <net/if.h>

#include <netlink/netlink.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>
#include <netlink/msg.h>
#include <netlink/attr.h>
#include <linux/nl80211.h>

/*
 * nl80211_ctrl.c — Strictly control-plane only:
 *   1) Channel & 20/40/80MHz center_freq1 switching
 *   2) L1 Hardware RX Filter via NL80211_ATTR_MNTR_FLAGS
 *   3) DFS / NO_IR regulatory check via NL80211_CMD_GET_WIPHY
 *   4) CCA Channel Utilization & Noise via NL80211_CMD_GET_SURVEY
 * (Packet injection NEVER uses nl80211; see inject.c using AF_PACKET.)
 */

uint16_t nl_channel_to_freq(uint16_t ch) {
    if (ch >= 1 && ch <= 13) return (uint16_t)(2407 + ch * 5);
    if (ch == 14) return 2484;
    if (ch >= 36 && ch <= 177) return (uint16_t)(5000 + ch * 5);
    return 0;
}

uint16_t nl_freq_to_channel(uint16_t freq) {
    if (freq == 2484) return 14;
    if (freq >= 2412 && freq <= 2472) return (uint16_t)((freq - 2407) / 5);
    if (freq >= 5180 && freq <= 5885) return (uint16_t)((freq - 5000) / 5);
    return 0;
}

uint16_t nl_calc_center_freq1(uint16_t ch, uint16_t bw_mhz) {
    uint16_t ctrl = nl_channel_to_freq(ch);
    if (ctrl == 0 || bw_mhz <= 20) return ctrl;

    if (bw_mhz == 40) {
        if (ch >= 1 && ch <= 7)   return (uint16_t)(ctrl + 10);
        if (ch >= 8 && ch <= 13)  return (uint16_t)(ctrl - 10);
        /* Standard 5GHz 40MHz pairs: (36,40)(44,48)(52,56)(60,64)(100,104)...(149,153)(157,161) */
        static const uint16_t ht40_plus[] = { 36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157 };
        static const uint16_t ht40_minus[] = { 40, 48, 56, 64, 104, 112, 120, 128, 136, 144, 153, 161 };
        for (size_t i = 0; i < sizeof(ht40_plus)/sizeof(ht40_plus[0]); i++) {
            if (ch == ht40_plus[i]) return (uint16_t)(ctrl + 10);
        }
        for (size_t i = 0; i < sizeof(ht40_minus)/sizeof(ht40_minus[0]); i++) {
            if (ch == ht40_minus[i]) return (uint16_t)(ctrl - 10);
        }
        return ctrl;
    }

    if (bw_mhz == 80) {
        if (ch >= 36  && ch <= 48)  return 5210;
        if (ch >= 52  && ch <= 64)  return 5290;
        if (ch >= 100 && ch <= 112) return 5530;
        if (ch >= 116 && ch <= 128) return 5610;
        if (ch >= 132 && ch <= 144) return 5690;
        if (ch >= 149 && ch <= 161) return 5775;
    }
    return ctrl;
}

typedef struct {
    int done;
    int err;
} nl_sync_state_t;

static int nl_err_cb(struct sockaddr_nl *nla, struct nlmsgerr *err, void *arg) {
    (void)nla;
    nl_sync_state_t *st = (nl_sync_state_t *)arg;
    st->err = err->error;
    st->done = 1;
    return NL_STOP;
}

static int nl_finish_cb(struct nl_msg *msg, void *arg) {
    (void)msg;
    nl_sync_state_t *st = (nl_sync_state_t *)arg;
    st->done = 1;
    return NL_SKIP;
}

static int nl_ack_cb(struct nl_msg *msg, void *arg) {
    (void)msg;
    nl_sync_state_t *st = (nl_sync_state_t *)arg;
    st->err = 0;
    st->done = 1;
    return NL_STOP;
}

static int nl_open_nl80211(struct nl_sock **out_sk, int *out_id) {
    struct nl_sock *sk = nl_socket_alloc();
    if (!sk) return -ENOMEM;
    if (genl_connect(sk) < 0) {
        nl_socket_free(sk);
        return -EIO;
    }
    int id = genl_ctrl_resolve(sk, "nl80211");
    if (id < 0) {
        nl_socket_free(sk);
        return -ENOENT;
    }
    *out_sk = sk;
    *out_id = id;
    return 0;
}

static int nl_run_msg(struct nl_sock *sk, struct nl_msg *msg,
                      nl_recvmsg_msg_cb_t valid_cb, void *cb_arg) {
    struct nl_cb *cb = nl_cb_alloc(NL_CB_DEFAULT);
    if (!cb) return -ENOMEM;

    nl_sync_state_t st = { .done = 0, .err = 0 };
    nl_cb_err(cb, NL_CB_CUSTOM, nl_err_cb, &st);
    nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, nl_finish_cb, &st);
    nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, nl_ack_cb, &st);
    if (valid_cb) {
        nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, valid_cb, cb_arg);
    }

    int rc = nl_send_auto_complete(sk, msg);
    if (rc < 0) {
        nl_cb_put(cb);
        return rc;
    }

    while (!st.done) {
        rc = nl_recvmsgs(sk, cb);
        if (rc < 0) {
            st.err = rc;
            break;
        }
    }
    nl_cb_put(cb);
    return st.err;
}

int nl_set_monitor_flags(const char *ifname, bool include_ctrl, bool include_fcsfail) {
    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0) return -ENODEV;

    struct nl_sock *sk = NULL;
    int family_id = 0;
    int rc = nl_open_nl80211(&sk, &family_id);
    if (rc < 0) return rc;

    struct nl_msg *msg = nlmsg_alloc();
    if (!msg) { nl_socket_free(sk); return -ENOMEM; }

    genlmsg_put(msg, 0, 0, family_id, 0, 0, NL80211_CMD_SET_INTERFACE, 0);
    nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifidx);
    nla_put_u32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR);

    struct nlattr *flags = nla_nest_start(msg, NL80211_ATTR_MNTR_FLAGS);
    if (flags) {
        /* Default: drop control & bad-FCS frames in MT76 silicon hardware */
        if (include_ctrl)    nla_put_flag(msg, NL80211_MNTR_FLAG_CONTROL);
        if (include_fcsfail) nla_put_flag(msg, NL80211_MNTR_FLAG_FCSFAIL);
        nla_nest_end(msg, flags);
    }

    rc = nl_run_msg(sk, msg, NULL, NULL);
    nlmsg_free(msg);
    nl_socket_free(sk);
    return rc;
}

int nl_set_channel(const char *ifname, uint16_t ch, uint16_t bw_mhz, uint16_t *out_freq) {
    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0) return -ENODEV;

    uint16_t ctrl = nl_channel_to_freq(ch);
    if (ctrl == 0) return -EINVAL;

    if (bw_mhz != 20 && bw_mhz != 40 && bw_mhz != 80) bw_mhz = 20;
    /* 2.4GHz cannot do 80MHz */
    if (ctrl < 3000 && bw_mhz == 80) bw_mhz = 40;
    uint16_t cf1 = nl_calc_center_freq1(ch, bw_mhz);
    uint32_t nl_bw = NL80211_CHAN_WIDTH_20;
    if (bw_mhz == 40 && cf1 != ctrl) nl_bw = NL80211_CHAN_WIDTH_40;
    else if (bw_mhz == 80 && cf1 != ctrl) nl_bw = NL80211_CHAN_WIDTH_80;
    else { bw_mhz = 20; cf1 = ctrl; nl_bw = NL80211_CHAN_WIDTH_20; }

    struct nl_sock *sk = NULL;
    int family_id = 0;
    int rc = nl_open_nl80211(&sk, &family_id);
    if (rc < 0) return rc;

    struct nl_msg *msg = nlmsg_alloc();
    if (!msg) { nl_socket_free(sk); return -ENOMEM; }

    genlmsg_put(msg, 0, 0, family_id, 0, 0, NL80211_CMD_SET_WIPHY, 0);
    nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifidx);
    nla_put_u32(msg, NL80211_ATTR_WIPHY_FREQ, ctrl);
    nla_put_u32(msg, NL80211_ATTR_CHANNEL_WIDTH, nl_bw);
    nla_put_u32(msg, NL80211_ATTR_CENTER_FREQ1, cf1);

    rc = nl_run_msg(sk, msg, NULL, NULL);
    nlmsg_free(msg);

    /* Fallback to 20_NOHT if driver rejects HT20 on a restricted channel */
    if (rc < 0 && nl_bw == NL80211_CHAN_WIDTH_20) {
        msg = nlmsg_alloc();
        if (msg) {
            genlmsg_put(msg, 0, 0, family_id, 0, 0, NL80211_CMD_SET_WIPHY, 0);
            nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifidx);
            nla_put_u32(msg, NL80211_ATTR_WIPHY_FREQ, ctrl);
            nla_put_u32(msg, NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_20_NOHT);
            rc = nl_run_msg(sk, msg, NULL, NULL);
            nlmsg_free(msg);
        }
    }

    nl_socket_free(sk);
    if (rc == 0 && out_freq) *out_freq = ctrl;
    return rc;
}

/* ---------- Query wiphy index for ifname, then DFS/NO_IR frequency flags ---------- */
typedef struct {
    uint32_t wiphy;
    bool     found;
} wiphy_idx_query_t;

static int get_if_wiphy_cb(struct nl_msg *msg, void *arg) {
    wiphy_idx_query_t *q = (wiphy_idx_query_t *)arg;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL);
    if (tb[NL80211_ATTR_WIPHY]) {
        q->wiphy = nla_get_u32(tb[NL80211_ATTR_WIPHY]);
        q->found = true;
    }
    return NL_SKIP;
}

typedef struct {
    uint16_t target_freq;
    bool     found;
    bool     is_dfs;
    bool     no_ir;
    bool     disabled;
} freq_flags_query_t;

static int get_wiphy_freqs_cb(struct nl_msg *msg, void *arg) {
    freq_flags_query_t *q = (freq_flags_query_t *)arg;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL);

    if (!tb[NL80211_ATTR_WIPHY_BANDS]) return NL_SKIP;

    struct nlattr *nl_band;
    int rem_band;
    nla_for_each_nested(nl_band, tb[NL80211_ATTR_WIPHY_BANDS], rem_band) {
        struct nlattr *tb_band[NL80211_BAND_ATTR_MAX + 1];
        nla_parse(tb_band, NL80211_BAND_ATTR_MAX, nla_data(nl_band), nla_len(nl_band), NULL);
        if (!tb_band[NL80211_BAND_ATTR_FREQS]) continue;

        struct nlattr *nl_freq;
        int rem_freq;
        nla_for_each_nested(nl_freq, tb_band[NL80211_BAND_ATTR_FREQS], rem_freq) {
            struct nlattr *tb_freq[NL80211_FREQUENCY_ATTR_MAX + 1];
            nla_parse(tb_freq, NL80211_FREQUENCY_ATTR_MAX, nla_data(nl_freq), nla_len(nl_freq), NULL);
            if (!tb_freq[NL80211_FREQUENCY_ATTR_FREQ]) continue;
            uint32_t f = nla_get_u32(tb_freq[NL80211_FREQUENCY_ATTR_FREQ]);
            if (f == q->target_freq) {
                q->found    = true;
                q->is_dfs   = (tb_freq[NL80211_FREQUENCY_ATTR_RADAR] != NULL);
                q->no_ir    = (tb_freq[NL80211_FREQUENCY_ATTR_NO_IR] != NULL);
                q->disabled = (tb_freq[NL80211_FREQUENCY_ATTR_DISABLED] != NULL);
                return NL_SKIP;
            }
        }
    }
    return NL_SKIP;
}

int nl_check_freq_flags(const char *ifname, uint16_t freq_mhz,
                        bool *is_dfs, bool *no_ir, bool *disabled) {
    if (is_dfs)   *is_dfs = false;
    if (no_ir)    *no_ir = false;
    if (disabled) *disabled = false;

    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0) return -ENODEV;

    struct nl_sock *sk = NULL;
    int family_id = 0;
    int rc = nl_open_nl80211(&sk, &family_id);
    if (rc < 0) return rc;

    wiphy_idx_query_t wq = { 0 };
    struct nl_msg *msg = nlmsg_alloc();
    if (!msg) { nl_socket_free(sk); return -ENOMEM; }
    genlmsg_put(msg, 0, 0, family_id, 0, 0, NL80211_CMD_GET_INTERFACE, 0);
    nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifidx);
    rc = nl_run_msg(sk, msg, get_if_wiphy_cb, &wq);
    nlmsg_free(msg);
    if (rc < 0 || !wq.found) {
        nl_socket_free(sk);
        return (rc < 0) ? rc : -ENOENT;
    }

    freq_flags_query_t fq = { .target_freq = freq_mhz };
    msg = nlmsg_alloc();
    if (!msg) { nl_socket_free(sk); return -ENOMEM; }
    genlmsg_put(msg, 0, 0, family_id, 0, NLM_F_DUMP, NL80211_CMD_GET_WIPHY, 0);
    nla_put_u32(msg, NL80211_ATTR_WIPHY, wq.wiphy);
    nla_put_flag(msg, NL80211_ATTR_SPLIT_WIPHY_DUMP);
    rc = nl_run_msg(sk, msg, get_wiphy_freqs_cb, &fq);
    nlmsg_free(msg);
    nl_socket_free(sk);

    if (fq.found) {
        if (is_dfs)   *is_dfs   = fq.is_dfs;
        if (no_ir)    *no_ir    = fq.no_ir;
        if (disabled) *disabled = fq.disabled;
        return 0;
    }
    return (rc < 0) ? rc : -ENOENT;
}

/* ---------- CCA Channel Utilization & Noise Survey ---------- */
typedef struct {
    bool     found;
    uint64_t time_active;
    uint64_t time_busy;
    int8_t   noise;
    bool     has_noise;
} survey_sample_t;

static int survey_cb(struct nl_msg *msg, void *arg) {
    survey_sample_t *s = (survey_sample_t *)arg;
    struct nlattr *tb[NL80211_ATTR_MAX + 1];
    struct nlattr *si[NL80211_SURVEY_INFO_MAX + 1];
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));

    nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL);
    if (!tb[NL80211_ATTR_SURVEY_INFO]) return NL_SKIP;
    if (nla_parse_nested(si, NL80211_SURVEY_INFO_MAX, tb[NL80211_ATTR_SURVEY_INFO], NULL))
        return NL_SKIP;

    if (!si[NL80211_SURVEY_INFO_IN_USE]) return NL_SKIP;

    s->found = true;
    if (si[NL80211_SURVEY_INFO_TIME])
        s->time_active = nla_get_u64(si[NL80211_SURVEY_INFO_TIME]);
    if (si[NL80211_SURVEY_INFO_TIME_BUSY])
        s->time_busy = nla_get_u64(si[NL80211_SURVEY_INFO_TIME_BUSY]);
    if (si[NL80211_SURVEY_INFO_NOISE]) {
        s->noise = (int8_t)nla_get_u8(si[NL80211_SURVEY_INFO_NOISE]);
        s->has_noise = true;
    }
    return NL_SKIP;
}

int nl_get_survey(const char *ifname, int *busy_pct, int *noise_dbm) {
    static uint64_t prev_active = 0;
    static uint64_t prev_busy   = 0;

    unsigned int ifidx = if_nametoindex(ifname);
    if (ifidx == 0) return -ENODEV;

    struct nl_sock *sk = NULL;
    int family_id = 0;
    int rc = nl_open_nl80211(&sk, &family_id);
    if (rc < 0) return rc;

    survey_sample_t cur = { 0 };
    struct nl_msg *msg = nlmsg_alloc();
    if (!msg) { nl_socket_free(sk); return -ENOMEM; }
    genlmsg_put(msg, 0, 0, family_id, 0, NLM_F_DUMP, NL80211_CMD_GET_SURVEY, 0);
    nla_put_u32(msg, NL80211_ATTR_IFINDEX, ifidx);

    rc = nl_run_msg(sk, msg, survey_cb, &cur);
    nlmsg_free(msg);
    nl_socket_free(sk);

    if (!cur.found) return (rc < 0) ? rc : -ENOENT;

    if (busy_pct) {
        if (prev_active > 0 && cur.time_active > prev_active && cur.time_busy >= prev_busy) {
            uint64_t da = cur.time_active - prev_active;
            uint64_t db = cur.time_busy - prev_busy;
            int pct = (da > 0) ? (int)((db * 100ULL) / da) : 0;
            if (pct > 100) pct = 100;
            *busy_pct = pct;
        }
        prev_active = cur.time_active;
        prev_busy   = cur.time_busy;
    }
    if (noise_dbm && cur.has_noise) {
        *noise_dbm = (int)cur.noise;
    }
    return 0;
}
