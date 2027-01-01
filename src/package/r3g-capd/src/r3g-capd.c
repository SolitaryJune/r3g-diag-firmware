#include "r3g_capd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

static r3g_ctx_t g_ctx;

static void sig_handler(int sig) {
    (void)sig;
    atomic_store(&g_ctx.running, false);
}

static void apply_capture_cpu_affinity(cpu_mode_t mode) {
    cpu_set_t set;
    CPU_ZERO(&set);
    /*
     * V5.1 Final CPU Affinity:
     *   - Default mode  : CPU3 (Core 1 VPE1, shares 32KB L1 with CPU2 Monitor IRQ)
     *   - Dualcore mode : CPU1 (Core 0 VPE1, parallel physical core over shared 256KB L2)
     */
    int target_cpu = (mode == CPU_MODE_DUALCORE) ? 1 : 3;
    CPU_SET(target_cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    (void)setpriority(PRIO_PROCESS, 0, -5);
}

static int open_tpacket_v3(r3g_ctx_t *ctx) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) return -errno;

    int ver = TPACKET_V3;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        int e = -errno; close(fd); return e;
    }

    struct tpacket_req3 req;
    memset(&req, 0, sizeof(req));
    req.tp_block_size       = TP3_BLOCK_SIZE; /* 64KB = 16 * PAGE_SIZE */
    req.tp_frame_size       = TP3_FRAME_SIZE; /* 4096B fits max 802.11+Radiotap */
    req.tp_block_nr         = TP3_BLOCK_NR;   /* 64 blocks = 4MB ring */
    req.tp_frame_nr         = (TP3_BLOCK_SIZE / TP3_FRAME_SIZE) * TP3_BLOCK_NR;
    req.tp_retire_blk_tov   = TP3_RETIRE_TOV_MS;
    req.tp_sizeof_priv      = 0;
    req.tp_feature_req_word = 0;

    if (setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
        int e = -errno; close(fd); return e;
    }

    size_t ring_len = (size_t)req.tp_block_size * req.tp_block_nr;
    void *ring = mmap(NULL, ring_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, fd, 0);
    if (ring == MAP_FAILED) {
        /* Fallback without MAP_LOCKED if ulimit -l is restricted */
        ring = mmap(NULL, ring_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    if (ring == MAP_FAILED) {
        int e = -errno; close(fd); return e;
    }

    unsigned int ifidx = if_nametoindex(ctx->ifname);
    if (ifidx == 0) {
        munmap(ring, ring_len);
        close(fd);
        return -ENODEV;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = (int)ifidx;

    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int e = -errno; munmap(ring, ring_len); close(fd); return e;
    }

    ctx->mon_fd       = fd;
    ctx->mon_ifindex  = (int)ifidx;
    ctx->tp3_ring     = ring;
    ctx->tp3_ring_len = ring_len;
    return 0;
}

int r3g_lock_channel(r3g_ctx_t *ctx, uint16_t ch, uint16_t bw_mhz) {
    pthread_mutex_lock(&ctx->ctrl_lock);
    uint16_t freq = 0;
    int rc = nl_set_channel(ctx->ifname, ch, bw_mhz, &freq);
    if (rc == 0) {
        ctx->channel  = ch;
        ctx->freq_mhz = freq;
        ctx->bw_mhz   = (bw_mhz == 40 || bw_mhz == 80) ? bw_mhz : 20;
        bool dis = false;
        (void)nl_check_freq_flags(ctx->ifname, freq, &ctx->cur_is_dfs, &ctx->cur_no_ir, &dis);
    }
    pthread_mutex_unlock(&ctx->ctrl_lock);
    return rc;
}

int r3g_set_capture_mode(r3g_ctx_t *ctx, cap_mode_t mode, bool ctrl, bool fcsfail) {
    pthread_mutex_lock(&ctx->ctrl_lock);
    ctx->cap_mode        = mode;
    ctx->include_ctrl    = ctrl;
    ctx->include_fcsfail = fcsfail;
    (void)nl_set_monitor_flags(ctx->ifname, ctrl, fcsfail);
    atomic_store(&ctx->req_reapply_bpf, 1);
    pthread_mutex_unlock(&ctx->ctrl_lock);
    return 0;
}

int r3g_start_scan(r3g_ctx_t *ctx, int band) {
    static const uint16_t ch24[] = { 1,2,3,4,5,6,7,8,9,10,11,12,13 };
    static const uint16_t ch50[] = {
        36,40,44,48,52,56,60,64,100,104,108,112,
        116,120,124,128,132,136,140,144,149,153,157,161
    };

    pthread_mutex_lock(&ctx->ctrl_lock);
    if (atomic_load(&ctx->scanning)) {
        pthread_mutex_unlock(&ctx->ctrl_lock);
        return -EBUSY;
    }

    ctx->saved_channel   = ctx->channel;
    ctx->saved_bw        = ctx->bw_mhz;
    ctx->saved_mode      = ctx->cap_mode;
    ctx->saved_capturing = atomic_load(&ctx->capturing);

    if (band == 24) {
        ctx->scan_ch_count = (int)(sizeof(ch24) / sizeof(ch24[0]));
        memcpy(ctx->scan_channels, ch24, sizeof(ch24));
    } else {
        ctx->scan_ch_count = (int)(sizeof(ch50) / sizeof(ch50[0]));
        memcpy(ctx->scan_channels, ch50, sizeof(ch50));
    }
    ctx->scan_ch_idx = 0;
    ctx->scan_next_hop_ms = 0;

    tracker_reset_scan(&ctx->tracker);
    /* Temporarily switch cBPF to HEADER mode during scan to discover encrypted STAs */
    (void)bpf_apply_mode(ctx->mon_fd, CAP_MODE_HEADER, false);
    atomic_store(&ctx->scanning, true);
    pthread_mutex_unlock(&ctx->ctrl_lock);
    return 0;
}

static void step_scan_hop(r3g_ctx_t *ctx, uint64_t now_ms) {
    if (!atomic_load(&ctx->scanning)) return;
    if (now_ms < ctx->scan_next_hop_ms) return;

    if (ctx->scan_ch_idx >= ctx->scan_ch_count) {
        /* Scan finished: restore previous channel, bandwidth, and cBPF mode */
        atomic_store(&ctx->scanning, false);
        if (ctx->saved_channel > 0) {
            (void)r3g_lock_channel(ctx, ctx->saved_channel, ctx->saved_bw);
        }
        (void)bpf_apply_mode(ctx->mon_fd, ctx->cap_mode, ctx->include_ctrl);
        atomic_store(&ctx->capturing, ctx->saved_capturing);
        return;
    }

    uint16_t ch = ctx->scan_channels[ctx->scan_ch_idx++];
    uint16_t freq = 0;
    if (nl_set_channel(ctx->ifname, ch, 20, &freq) == 0) {
        ctx->channel  = ch;
        ctx->freq_mhz = freq;
        ctx->bw_mhz   = 20;
    }
    ctx->scan_next_hop_ms = now_ms + 150ULL; /* 150ms dwell per channel */
}

static void process_tp3_block(r3g_ctx_t *ctx, struct tpacket_block_desc *pbd) {
    uint32_t num = pbd->hdr.bh1.num_pkts;
    struct tpacket3_hdr *ppd = (struct tpacket3_hdr *)((uint8_t *)pbd + pbd->hdr.bh1.offset_to_first_pkt);
    uint64_t now_ms = mono_ms();
    bool do_cap  = atomic_load_explicit(&ctx->capturing, memory_order_relaxed);
    bool do_scan = atomic_load_explicit(&ctx->scanning, memory_order_relaxed);

    for (uint32_t i = 0; i < num; i++) {
        const uint8_t *pkt = (const uint8_t *)ppd + ppd->tp_mac;
        uint32_t incl_len  = ppd->tp_snaplen;
        uint32_t orig_len  = ppd->tp_len;

        if (do_cap || do_scan) {
            atomic_fetch_add_explicit(&ctx->pkts_rx_delta, 1U, memory_order_relaxed);
            atomic_fetch_add_explicit(&ctx->bytes_rx_delta, incl_len, memory_order_relaxed);
            tracker_process_frame(ctx, pkt, incl_len, now_ms);
            if (do_cap && !do_scan) {
                if (slab_pool_append(&ctx->pool, ppd->tp_sec, ppd->tp_nsec / 1000U,
                                     pkt, incl_len, orig_len, now_ms) == 0) {
                    atomic_fetch_add_explicit(&ctx->pkts_stored_delta, 1U, memory_order_relaxed);
                }
            }
        }
        ppd = (struct tpacket3_hdr *)((uint8_t *)ppd + ppd->tp_next_offset);
    }
}

static int run_rpc_query(const char *json_req) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", R3G_SOCK_PATH);
    if (connect(fd, (struct sockaddr *)&su, sizeof(su)) < 0) {
        fprintf(stderr, "{\"ok\":false,\"error\":\"r3g-capd not running\"}\n");
        close(fd);
        return 1;
    }
    size_t len = strlen(json_req);
    (void)write(fd, json_req, len);
    (void)write(fd, "\n", 1);
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        (void)fwrite(buf, 1, (size_t)n, stdout);
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    memset(&g_ctx, 0, sizeof(g_ctx));
    snprintf(g_ctx.ifname, sizeof(g_ctx.ifname), "mon0");
    g_ctx.mon_fd    = -1;
    g_ctx.http_port = R3G_HTTP_PORT;
    g_ctx.cap_mode  = CAP_MODE_DIAG;
    g_ctx.bw_mhz    = 20;
    g_ctx.noise_dbm = -95;
    uint32_t pool_mb  = SLAB_POOL_DEFAULT_MB;
    uint32_t ring_mb  = SLAB_RING_MAX_MB;
    uint32_t latch_mb = SLAB_LATCH_MAX_MB;
    uint16_t init_ch  = 36;

    int opt;
    while ((opt = getopt(argc, argv, "i:p:m:c:q:h")) != -1) {
        switch (opt) {
        case 'i': snprintf(g_ctx.ifname, sizeof(g_ctx.ifname), "%s", optarg); break;
        case 'p': g_ctx.http_port = atoi(optarg); break;
        case 'm':
            pool_mb = (uint32_t)atoi(optarg);
            ring_mb = (pool_mb * 2) / 3;
            latch_mb = pool_mb - ring_mb;
            break;
        case 'c': init_ch = (uint16_t)atoi(optarg); break;
        case 'q': return run_rpc_query(optarg);
        default:
            fprintf(stderr, "Usage: %s [-i mon0] [-p 8088] [-m 96] [-c 36]\n", argv[0]);
            return 1;
        }
    }

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);
    signal(SIGPIPE, SIG_IGN);

    pthread_mutex_init(&g_ctx.mon_tx_lock, NULL);
    pthread_mutex_init(&g_ctx.ctrl_lock, NULL);
    tracker_init(&g_ctx.tracker);

    if (slab_pool_init(&g_ctx.pool, pool_mb, ring_mb, latch_mb) < 0) {
        fprintf(stderr, "r3g-capd: failed to allocate %uMB slab pool\n", pool_mb);
        return 1;
    }

    /* Wait up to 10s for mon0 interface on boot */
    int rc = -ENODEV;
    for (int retry = 0; retry < 20; retry++) {
        rc = open_tpacket_v3(&g_ctx);
        if (rc == 0) break;
        usleep(500000);
    }
    if (rc < 0) {
        fprintf(stderr, "r3g-capd: failed to open TPACKET_V3 on %s: %s\n",
                g_ctx.ifname, strerror(-rc));
        slab_pool_destroy(&g_ctx.pool);
        return 1;
    }

    /* L1 Hardware RX Filter + L2 Kernel cBPF + initial channel */
    (void)nl_set_monitor_flags(g_ctx.ifname, g_ctx.include_ctrl, g_ctx.include_fcsfail);
    (void)bpf_apply_mode(g_ctx.mon_fd, g_ctx.cap_mode, g_ctx.include_ctrl);
    (void)r3g_lock_channel(&g_ctx, init_ch, 20);

    atomic_store(&g_ctx.running, true);
    atomic_store(&g_ctx.capturing, true); /* Blackbox armed immediately on boot */

    pthread_t ctrl_tid;
    if (pthread_create(&ctrl_tid, NULL, ctrl_http_thread, &g_ctx) != 0) {
        fprintf(stderr, "r3g-capd: failed to spawn ctrl_http_thread\n");
        return 1;
    }

    /* Pin Capture Thread to CPU3 (Core 1 VPE1) with nice -5 */
    apply_capture_cpu_affinity(g_ctx.cpu_mode);

    uint32_t blk_idx = 0;
    struct pollfd pfd = { .fd = g_ctx.mon_fd, .events = POLLIN };

    while (atomic_load(&g_ctx.running)) {
        if (atomic_exchange(&g_ctx.req_reapply_bpf, 0)) {
            (void)bpf_apply_mode(g_ctx.mon_fd, g_ctx.cap_mode, g_ctx.include_ctrl);
        }
        int cm = atomic_exchange(&g_ctx.req_cpu_mode, 0);
        if (cm > 0) {
            apply_capture_cpu_affinity((cpu_mode_t)(cm - 1));
        }

        step_scan_hop(&g_ctx, mono_ms());

        struct tpacket_block_desc *pbd =
            (struct tpacket_block_desc *)((uint8_t *)g_ctx.tp3_ring + ((size_t)blk_idx * TP3_BLOCK_SIZE));

        if ((pbd->hdr.bh1.block_status & TP_STATUS_USER) == 0) {
            (void)poll(&pfd, 1, atomic_load(&g_ctx.scanning) ? 20 : 50);
            continue;
        }

        process_tp3_block(&g_ctx, pbd);
        __sync_synchronize();
        pbd->hdr.bh1.block_status = TP_STATUS_KERNEL;
        blk_idx = (blk_idx + 1) % TP3_BLOCK_NR;
    }

    pthread_join(ctrl_tid, NULL);
    munmap(g_ctx.tp3_ring, g_ctx.tp3_ring_len);
    close(g_ctx.mon_fd);
    slab_pool_destroy(&g_ctx.pool);
    return 0;
}
