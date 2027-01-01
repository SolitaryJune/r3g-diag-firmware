#ifndef R3G_CAPD_H
#define R3G_CAPD_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdatomic.h>
#include <pthread.h>
#include <time.h>

#define R3G_VERSION            "5.1.0"
#define R3G_SOCK_PATH          "/var/run/r3g-capd.sock"
#define R3G_LATCH_JSON_PATH    "/tmp/r3g-latches.json"
#define R3G_HTTP_PORT          8088

/* 96MB Unified Slab Pool = 384 * 256KB (zero runtime malloc/free) */
#define SLAB_SIZE              (256U * 1024U)
#define SLAB_POOL_DEFAULT_MB   96U
#define SLAB_RING_MAX_MB       64U
#define SLAB_LATCH_MAX_MB      32U
#define SLAB_RING_MAX_SEC      60U

/* TPACKET_V3 ring: 64 * 64KB = 4MB (block_size strictly PAGE_SIZE power-of-2) */
#define TP3_BLOCK_SIZE         65536U
#define TP3_FRAME_SIZE         4096U
#define TP3_BLOCK_NR           64U
#define TP3_RETIRE_TOV_MS      20U

/* PCAP link-layer type: IEEE 802.11 + Radiotap header */
#define DLT_IEEE802_11_RADIO   127U
#define PCAP_MAGIC             0xa1b2c3d4U
#define PCAP_SNAPLEN           65535U

#define MAX_APS                128
#define MAX_STAS               256
#define MAX_LATCHES            32
#define MAX_LATCH_SLABS        128
#define MAX_LATCH_PINNED       2
#define MAX_LATCH_EVENTS       16
#define MAX_STREAM_CLIENTS     4
#define MAX_COOLDOWN_SLOTS     64

/* MIPS-safe unaligned little/big-endian helpers (zero SIGBUS risk) */
static inline uint16_t get_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint16_t get_be16(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline bool mac_is_multicast(const uint8_t mac[6]) {
    return (mac[0] & 0x01) != 0;
}

static inline bool mac_is_zero(const uint8_t mac[6]) {
    return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
}

static inline bool mac_is_local_admin(const uint8_t mac[6]) {
    return (mac[0] & 0x02) != 0;
}

static inline uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static inline uint64_t mono_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000ULL);
}

/* Native PCAP wire headers stored directly inside slabs */
typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
} pcap_global_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_rec_hdr_t;

typedef enum {
    CAP_MODE_DIAG    = 0, /* Mgmt + unencrypted Data (EAPOL/open DHCP), drop enc Data & Ctrl */
    CAP_MODE_HEADER  = 1, /* Mgmt + unenc Data full; enc Data truncated to 96B Radiotap+MAC */
    CAP_MODE_SNAP256 = 2, /* All frames truncated to 256B */
    CAP_MODE_FULL    = 3  /* Full 65535B raw frames */
} cap_mode_t;

typedef enum {
    PMF_NONE     = 0,
    PMF_OPTIONAL = 1,
    PMF_REQUIRED = 2
} pmf_mode_t;

typedef enum {
    SEC_OPEN = 0,
    SEC_WEP  = 1,
    SEC_WPA  = 2,
    SEC_WPA2 = 3,
    SEC_WPA3 = 4,
    SEC_WPA2_WPA3 = 5
} sec_mode_t;

typedef enum {
    LATCH_EVT_DEAUTH     = 1,
    LATCH_EVT_AUTH_ASSOC = 2,
    LATCH_EVT_EAPOL_FAIL = 3,
    LATCH_EVT_ROAM_RSSI  = 4,
    LATCH_EVT_CONGESTION = 5,
    LATCH_EVT_MANUAL     = 6,
    LATCH_EVT_DEAUTH_TRG = 7
} latch_event_type_t;

typedef enum {
    CPU_MODE_DEFAULT  = 0, /* CPU2 IRQ + CPU3 Capture (same Core 1 L1 cache) */
    CPU_MODE_DUALCORE = 1  /* CPU2 IRQ + CPU1 Capture (Core 1 + Core 0 parallel) */
} cpu_mode_t;

/* --------------------------------------------------------------------------
 * Slab Pool (Zero-Copy Rolling Blackbox + Zero-Copy Latch + Live Stream)
 * -------------------------------------------------------------------------- */
typedef struct {
    uint8_t         *data;
    uint32_t         id;
    uint32_t         used;        /* bytes currently valid in slab */
    uint32_t         pkt_count;
    uint64_t         seq;         /* monotonic ring generation sequence */
    uint32_t         first_ts;    /* wall-clock epoch sec of first pkt */
    uint32_t         last_ts;     /* wall-clock epoch sec of last pkt */
    uint64_t         first_ms;    /* monotonic ms of first pkt */
    uint64_t         last_ms;     /* monotonic ms of last pkt */
    _Atomic uint32_t refcount;    /* C11 atomic refcount (ring + latches + streams) */
    bool             in_ring;
    bool             sealed;
} slab_t;

typedef struct {
    uint32_t          ts_sec;
    latch_event_type_t type;
    uint16_t          code;       /* reason/status code or metric */
    int8_t            rssi;
    uint8_t           bssid[6];
    uint8_t           sta[6];
    char              detail[96];
} latch_event_note_t;

typedef struct {
    uint32_t          id;
    bool              active;
    bool              pinned;
    bool              pending;    /* waiting until T+10s to freeze */
    uint32_t          trigger_ts;
    uint64_t          trigger_ms;
    uint64_t          end_ms;     /* trigger_ms + post_ms (default 10000ms) */
    uint64_t          window_start_ms; /* trigger_ms - pre_ms (default 20000ms) */
    uint16_t          channel;
    uint16_t          bw_mhz;
    latch_event_type_t primary_type;
    uint16_t          reason_code;
    int8_t            rssi;
    uint8_t           bssid[6];
    uint8_t           sta[6];
    char              summary[128];

    uint32_t          slab_ids[MAX_LATCH_SLABS];
    uint32_t          slab_count;
    uint64_t          total_bytes;
    uint32_t          total_pkts;

    latch_event_note_t notes[MAX_LATCH_EVENTS];
    uint32_t          note_count;
} latch_record_t;

typedef struct {
    slab_t          *slabs;
    uint32_t         total_slabs;
    uint32_t         ring_max_slabs;
    uint32_t         latch_max_slabs;

    /* Ring queue of slab indices currently belonging to the blackbox */
    uint32_t        *ring_ids;
    uint32_t         ring_head;   /* oldest slab index in ring_ids */
    uint32_t         ring_count;  /* number of slabs currently in ring */
    uint32_t         cur_slab;    /* active write slab id */
    uint64_t         next_seq;    /* monotonic slab sequence */

    /* Free list stack */
    uint32_t        *free_stack;
    uint32_t         free_top;

    /* Latch table */
    latch_record_t   latches[MAX_LATCHES];
    uint32_t         next_latch_id;
    uint32_t         latch_slabs_used;

    pthread_mutex_t  lock;
} slab_pool_t;

/* --------------------------------------------------------------------------
 * AP / STA Discovery Tables & Inline State Machine
 * -------------------------------------------------------------------------- */
typedef struct {
    bool        valid;
    uint8_t     bssid[6];
    char        ssid[33];
    bool        hidden;
    uint16_t    channel;
    uint16_t    freq_mhz;
    uint16_t    bw_mhz;
    int8_t      rssi;
    int8_t      noise;
    sec_mode_t  sec;
    pmf_mode_t  pmf;
    bool        has_bss_load;
    uint16_t    sta_count;
    uint8_t     chan_util_pct;
    bool        is_dfs;
    uint64_t    last_seen_ms;
    uint32_t    beacon_count;
} ap_entry_t;

typedef struct {
    bool        valid;
    uint8_t     mac[6];
    uint8_t     bssid[6];
    bool        random_mac;
    int8_t      rssi;
    int16_t     rssi_ewma_x8;     /* fixed-point EWMA * 8 */
    int8_t      rssi_ref_3s;
    uint64_t    rssi_ref_ms;
    uint64_t    last_seen_ms;
    uint32_t    pkt_count;

    /* Auth/Assoc retry tracking */
    uint8_t     auth_req_cnt;
    uint64_t    auth_win_ms;
    uint8_t     assoc_req_cnt;
    uint64_t    assoc_win_ms;

    /* EAPOL 4-Way tracking */
    bool        eapol_m1_pending;
    uint64_t    eapol_m1_ms;
    uint8_t     eapol_m1_cnt;
    uint8_t     eapol_m3_cnt;
} sta_entry_t;

typedef struct {
    uint64_t    last_ms;
    latch_event_type_t type;
    uint8_t     mac[6];
} cooldown_entry_t;

typedef struct {
    ap_entry_t        aps[MAX_APS];
    sta_entry_t       stas[MAX_STAS];
    cooldown_entry_t  cooldowns[MAX_COOLDOWN_SLOTS];
    uint32_t          cooldown_idx;

    /* Auto-latch configuration */
    bool              latch_enabled;
    bool              ignore_benign_reason; /* ignore Reason 3 & 8 */
    bool              filter_target_only;
    bool              has_target_bssid;
    bool              has_target_sta;
    uint8_t           target_bssid[6];
    uint8_t           target_sta[6];
    uint64_t          target_sta_last_ms;
    bool              target_sta_silence_alerted;

    /* Congestion streak counter */
    uint32_t          high_busy_streak;
    uint64_t          prev_tp_drops;
    uint64_t          prev_rx_dropped;

    /* Probe RTT measurement */
    bool              probe_wait;
    uint8_t           probe_bssid[6];
    uint64_t          probe_tx_us;
    int64_t           last_probe_rtt_us;

    pthread_mutex_t   lock;
} diag_tracker_t;

/* --------------------------------------------------------------------------
 * Global Daemon Context
 * -------------------------------------------------------------------------- */
typedef struct {
    char              ifname[32];
    int               mon_fd;
    int               mon_ifindex;
    void             *tp3_ring;
    size_t            tp3_ring_len;

    _Atomic bool      running;
    _Atomic bool      capturing;
    _Atomic bool      scanning;
    _Atomic int       req_reapply_bpf;
    _Atomic int       req_cpu_mode;

    cap_mode_t        cap_mode;
    bool              include_ctrl;
    bool              include_fcsfail;
    uint16_t          channel;
    uint16_t          freq_mhz;
    uint16_t          bw_mhz;
    bool              cur_is_dfs;
    bool              cur_no_ir;
    cpu_mode_t        cpu_mode;
    int               http_port;

    /* Scan state */
    uint16_t          scan_channels[32];
    int               scan_ch_count;
    int               scan_ch_idx;
    uint64_t          scan_next_hop_ms;
    uint16_t          saved_channel;
    uint16_t          saved_bw;
    cap_mode_t        saved_mode;
    bool              saved_capturing;

    /* Live metrics (updated by capture & 1s control tick) */
    _Atomic uint32_t  pkts_rx_delta;
    _Atomic uint32_t  bytes_rx_delta;
    _Atomic uint32_t  pkts_stored_delta;
    _Atomic uint32_t  stream_drops_delta;
    uint64_t          pkts_rx;
    uint64_t          bytes_rx;
    uint64_t          pkts_stored;
    uint64_t          stream_drops;
    uint64_t          pps;
    uint64_t          bps;
    uint64_t          tp_drops;
    uint64_t          rx_dropped;
    int               chan_busy_pct;
    int               noise_dbm;
    int               cpu0_pct;
    int               cpu1_pct;
    uint32_t          mem_total_kb;
    uint32_t          mem_avail_kb;
    bool              usb3_emi_warn;
    uint64_t          last_deauth_ms;
    uint32_t          active_streams;

    slab_pool_t       pool;
    diag_tracker_t    tracker;
    pthread_mutex_t   mon_tx_lock;
    pthread_mutex_t   ctrl_lock;
} r3g_ctx_t;

/* slab_pool.c */
int      slab_pool_init(slab_pool_t *p, uint32_t total_mb, uint32_t ring_mb, uint32_t latch_mb);
void     slab_pool_destroy(slab_pool_t *p);
void     slab_pool_reset_ring(slab_pool_t *p);
int      slab_pool_append(slab_pool_t *p, uint32_t ts_sec, uint32_t ts_usec,
                          const uint8_t *pkt, uint32_t incl_len, uint32_t orig_len,
                          uint64_t now_ms);
uint32_t slab_pool_arm_latch(slab_pool_t *p, latch_event_type_t type,
                             uint32_t pre_ms, uint32_t post_ms,
                             uint16_t channel, uint16_t bw_mhz,
                             uint16_t reason_code, int8_t rssi,
                             const uint8_t bssid[6], const uint8_t sta[6],
                             const char *summary, uint64_t now_ms);
void     slab_pool_tick_latches(slab_pool_t *p, uint64_t now_ms);
uint32_t slab_pool_manual_snapshot(slab_pool_t *p, uint32_t window_sec,
                                   uint16_t channel, uint16_t bw_mhz, uint64_t now_ms);
int      slab_pool_pin_latch(slab_pool_t *p, uint32_t latch_id, bool pin);
int      slab_pool_clear_latch(slab_pool_t *p, uint32_t latch_id, bool clear_all);
void     slab_pool_write_meta_json(slab_pool_t *p, const char *path);
void     slab_pool_stats(slab_pool_t *p, uint32_t *ring_slabs, uint32_t *latch_slabs,
                         uint32_t *free_slabs, uint32_t *latch_count);

typedef struct {
    uint32_t       slab_id;
    uint64_t       seq;
    const uint8_t *ptr;
    uint32_t       len;
    bool           sealed;
} slab_slice_t;

int      slab_pool_acquire_stream(slab_pool_t *p, uint64_t *cursor_seq, uint32_t *cursor_off,
                                  uint32_t max_lag_slabs, slab_slice_t *out, int max_slices,
                                  bool *jumped);
int      slab_pool_acquire_download(slab_pool_t *p, uint32_t latch_id, uint32_t snapshot_sec,
                                    slab_slice_t *out, int max_slices, uint64_t *total_bytes,
                                    uint64_t now_ms);
void     slab_pool_release_slices(slab_pool_t *p, const slab_slice_t *slices, int count);

/* bpf_filter.c */
int      bpf_apply_mode(int sock_fd, cap_mode_t mode, bool include_ctrl);

/* nl80211_ctrl.c */
uint16_t nl_channel_to_freq(uint16_t ch);
uint16_t nl_freq_to_channel(uint16_t freq);
uint16_t nl_calc_center_freq1(uint16_t ch, uint16_t bw_mhz);
int      nl_set_monitor_flags(const char *ifname, bool include_ctrl, bool include_fcsfail);
int      nl_set_channel(const char *ifname, uint16_t ch, uint16_t bw_mhz, uint16_t *out_freq);
int      nl_check_freq_flags(const char *ifname, uint16_t freq_mhz,
                             bool *is_dfs, bool *no_ir, bool *disabled);
int      nl_get_survey(const char *ifname, int *busy_pct, int *noise_dbm);

/* ieee80211_parse.c */
void     tracker_init(diag_tracker_t *t);
void     tracker_reset_scan(diag_tracker_t *t);
void     tracker_process_frame(r3g_ctx_t *ctx, const uint8_t *pkt, uint32_t len, uint64_t now_ms);
void     tracker_tick_1s(r3g_ctx_t *ctx, uint64_t now_ms);
const char *reason_code_str(uint16_t code);
const char *pmf_mode_str(pmf_mode_t m);
const char *sec_mode_str(sec_mode_t s);
const char *cap_mode_str(cap_mode_t m);
const char *latch_type_str(latch_event_type_t t);

/* inject.c */
int      inject_probe_req(r3g_ctx_t *ctx, const uint8_t bssid[6], const char *ssid,
                          uint8_t count, char *err_buf, size_t err_len);
int      inject_deauth(r3g_ctx_t *ctx, const uint8_t bssid[6], const uint8_t sta[6],
                       uint16_t target_channel, bool authorized, bool expert_mode,
                       bool *pmf_warn, char *err_buf, size_t err_len);

/* http_rpc.c */
void    *ctrl_http_thread(void *arg);
int      parse_mac_str(const char *s, uint8_t mac[6]);
void     format_mac_str(const uint8_t mac[6], char out[18]);

/* r3g-capd.c */
int      r3g_start_scan(r3g_ctx_t *ctx, int band); /* 24 or 50 */
int      r3g_lock_channel(r3g_ctx_t *ctx, uint16_t ch, uint16_t bw_mhz);
int      r3g_set_capture_mode(r3g_ctx_t *ctx, cap_mode_t mode, bool ctrl, bool fcsfail);

#endif /* R3G_CAPD_H */
