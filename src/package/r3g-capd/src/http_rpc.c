#include "r3g_capd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <linux/if_packet.h>

#define MAX_EPOLL_EVENTS 32
#define HTTP_MAX_CONNS   12
#define STREAM_BATCH_BYTES 32768U
#define STREAM_FLUSH_MS    20ULL
#define STREAM_MAX_LAG_SLABS 128U /* 32MB lag cap before fast-forward */

/* ---------------- MAC & JSON Utility Helpers ---------------- */
int parse_mac_str(const char *s, uint8_t mac[6]) {
    if (!s) return -1;
    unsigned int b[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return -1;
    }
    for (int i = 0; i < 6; i++) mac[i] = (uint8_t)b[i];
    return 0;
}

void format_mac_str(const uint8_t mac[6], char out[18]) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static void json_escape(const char *in, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 6 < out_sz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c >= 0x20 && c != 0x7f) {
            out[j++] = (char)c;
        } else {
            out[j++] = '?';
        }
    }
    out[j] = '\0';
}

/* Lightweight JSON value extractors (zero external JSON library needed) */
static bool json_get_str(const char *json, const char *key, char *out, size_t out_sz) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return false;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_sz) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return true;
}

static bool json_get_int(const char *json, const char *key, int *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (!(*p == '-' || isdigit((unsigned char)*p))) return false;
    *out = atoi(p);
    return true;
}

static bool json_get_bool(const char *json, const char *key, bool *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (strncmp(p, "true", 4) == 0 || *p == '1')  { *out = true;  return true; }
    if (strncmp(p, "false", 5) == 0 || *p == '0') { *out = false; return true; }
    return false;
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* ---------------- System Metrics & R3G LEDs ---------------- */
static void update_cpu_mem_stats(r3g_ctx_t *ctx) {
    static uint64_t prev_tot[4], prev_idle[4];
    FILE *fp = fopen("/proc/stat", "r");
    if (fp) {
        char line[256];
        int c_pct[4] = { 0, 0, 0, 0 };
        while (fgets(line, sizeof(line), fp)) {
            int cid = -1;
            unsigned long long u, n, s, id, io, irq, sirq, st;
            if (sscanf(line, "cpu%d %llu %llu %llu %llu %llu %llu %llu %llu",
                       &cid, &u, &n, &s, &id, &io, &irq, &sirq, &st) >= 5 &&
                cid >= 0 && cid < 4) {
                uint64_t tot = u + n + s + id + io + irq + sirq + st;
                uint64_t idle = id + io;
                uint64_t dt = tot - prev_tot[cid];
                uint64_t di = idle - prev_idle[cid];
                if (prev_tot[cid] > 0 && dt > 0) {
                    c_pct[cid] = (int)(((dt - di) * 100ULL) / dt);
                }
                prev_tot[cid] = tot;
                prev_idle[cid] = idle;
            }
        }
        fclose(fp);
        ctx->cpu0_pct = (c_pct[0] + c_pct[1]) / 2;
        ctx->cpu1_pct = (c_pct[2] + c_pct[3]) / 2;
    }

    fp = fopen("/proc/meminfo", "r");
    if (fp) {
        char line[128];
        while (fgets(line, sizeof(line), fp)) {
            unsigned int val = 0;
            if (sscanf(line, "MemTotal: %u kB", &val) == 1)     ctx->mem_total_kb = val;
            if (sscanf(line, "MemAvailable: %u kB", &val) == 1) ctx->mem_avail_kb = val;
        }
        fclose(fp);
    }

    /* Read netdev rx_dropped */
    char path[320];
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_dropped", ctx->ifname);
    fp = fopen(path, "r");
    if (fp) {
        unsigned long long v = 0;
        if (fscanf(fp, "%llu", &v) == 1) ctx->rx_dropped = v;
        fclose(fp);
    }

    /* Read TPACKET_V3 socket statistics (tp_drops) */
    if (ctx->mon_fd >= 0) {
        struct tpacket_stats_v3 st;
        socklen_t slen = sizeof(st);
        if (getsockopt(ctx->mon_fd, SOL_PACKET, PACKET_STATISTICS, &st, &slen) == 0) {
            ctx->tp_drops += st.tp_drops;
        }
    }

    /* Check USB 3.0 5Gbps EMI when listening on 2.4GHz */
    bool has_usb3_5g = (access("/tmp/r3g-usb3-5g", F_OK) == 0);
    if (!has_usb3_5g) {
        DIR *d = opendir("/sys/bus/usb/devices");
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.' || strncmp(de->d_name, "usb", 3) == 0 || strchr(de->d_name, ':') != NULL) continue;
                snprintf(path, sizeof(path), "/sys/bus/usb/devices/%s/speed", de->d_name);
                fp = fopen(path, "r");
                if (fp) {
                    int spd = 0;
                    if (fscanf(fp, "%d", &spd) == 1 && spd >= 5000) has_usb3_5g = true;
                    fclose(fp);
                }
                if (has_usb3_5g) break;
            }
            closedir(d);
        }
    }
    ctx->usb3_emi_warn = (has_usb3_5g && ctx->freq_mhz > 0 && ctx->freq_mhz < 3000);
}

static void write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        (void)write(fd, val, strlen(val));
        close(fd);
    }
}

static void set_led(const char *color, const char *trigger, const char *bright,
                    const char *delay_on, const char *delay_off) {
    char p[128];
    snprintf(p, sizeof(p), "/sys/class/leds/%s:status/trigger", color);
    if (access(p, W_OK) != 0) return;
    write_sysfs_str(p, trigger);
    if (strcmp(trigger, "timer") == 0 && delay_on && delay_off) {
        snprintf(p, sizeof(p), "/sys/class/leds/%s:status/delay_on", color);
        write_sysfs_str(p, delay_on);
        snprintf(p, sizeof(p), "/sys/class/leds/%s:status/delay_off", color);
        write_sysfs_str(p, delay_off);
    } else if (bright) {
        snprintf(p, sizeof(p), "/sys/class/leds/%s:status/brightness", color);
        write_sysfs_str(p, bright);
    }
}

static void update_leds(r3g_ctx_t *ctx) {
    static int last_state = -1;
    uint32_t latch_cnt = 0;
    slab_pool_stats(&ctx->pool, NULL, NULL, NULL, &latch_cnt);

    int state = 0; /* 0=idle(blue solid), 1=cap(blue slow), 2=latched(yellow fast), 3=warn(red fast) */
    if (ctx->usb3_emi_warn) {
        state = 3;
    } else if (latch_cnt > 0) {
        state = 2;
    } else if (atomic_load(&ctx->capturing)) {
        state = 1;
    }
    if (state == last_state) return;
    last_state = state;

    /* Reset all three channels first */
    set_led("blue",   "none", "0", NULL, NULL);
    set_led("yellow", "none", "0", NULL, NULL);
    set_led("red",    "none", "0", NULL, NULL);

    if (state == 3) {
        set_led("red", "timer", NULL, "150", "150");
    } else if (state == 2) {
        set_led("yellow", "timer", NULL, "200", "200");
    } else if (state == 1) {
        set_led("blue", "timer", NULL, "600", "600");
    } else {
        set_led("blue", "none", "1", NULL, NULL);
    }
}

/* ---------------- HTTP Zero-Copy Streaming & Download (:8088) ---------------- */
typedef enum {
    CONN_IDLE = 0,
    CONN_REQ_READ,
    CONN_LIVE_STREAM,
    CONN_DOWNLOAD
} http_conn_kind_t;

typedef struct {
    int               fd;
    http_conn_kind_t  kind;
    char              req_buf[512];
    size_t            req_len;
    bool              hdr_sent;

    /* Live stream zero-copy cursor */
    uint64_t          cursor_seq;
    uint32_t          cursor_off;
    uint64_t          last_flush_ms;

    /* Download zero-copy pinned slabs */
    slab_slice_t      dl_slices[MAX_LATCH_SLABS];
    int               dl_count;
    int               dl_idx;
    uint32_t          dl_off;
} http_conn_t;

static void close_http_conn(r3g_ctx_t *ctx, int epfd, http_conn_t *c) {
    if (c->fd < 0) return;
    epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);
    if (c->kind == CONN_DOWNLOAD && c->dl_count > 0) {
        slab_pool_release_slices(&ctx->pool, c->dl_slices, c->dl_count);
    }
    if (c->kind == CONN_LIVE_STREAM && ctx->active_streams > 0) {
        ctx->active_streams--;
    }
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static int send_all_nb(int fd, const void *buf, size_t len) {
    ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
    if (n == (ssize_t)len) return 0;
    return -1;
}

static void start_http_response(r3g_ctx_t *ctx, int epfd, http_conn_t *c) {
    pcap_global_hdr_t gh = {
        .magic = PCAP_MAGIC,
        .version_major = 2,
        .version_minor = 4,
        .thiszone = 0,
        .sigfigs = 0,
        .snaplen = PCAP_SNAPLEN,
        .network = DLT_IEEE802_11_RADIO
    };

    if (strncmp(c->req_buf, "GET /health", 11) == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        (void)send_all_nb(c->fd, resp, strlen(resp));
        close_http_conn(ctx, epfd, c);
        return;
    }

    if (strncmp(c->req_buf, "GET /live.pcap", 14) == 0) {
        if (ctx->active_streams >= MAX_STREAM_CLIENTS) {
            const char *busy = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 16\r\nConnection: close\r\n\r\nToo many streams";
            (void)send_all_nb(c->fd, busy, strlen(busy));
            close_http_conn(ctx, epfd, c);
            return;
        }
        const char *hdr =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/vnd.tcpdump.pcap\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n";
        struct iovec iov[2] = {
            { .iov_base = (void *)hdr, .iov_len = strlen(hdr) },
            { .iov_base = &gh,         .iov_len = sizeof(gh) }
        };
        if (writev(c->fd, iov, 2) < (ssize_t)(strlen(hdr) + sizeof(gh))) {
            close_http_conn(ctx, epfd, c);
            return;
        }
        c->kind = CONN_LIVE_STREAM;
        c->hdr_sent = true;
        c->cursor_seq = 0;
        c->cursor_off = 0;
        c->last_flush_ms = mono_ms();
        ctx->active_streams++;
        return;
    }

    uint32_t latch_id = 0;
    bool is_snapshot = false;
    if (sscanf(c->req_buf, "GET /latch/%u.pcap", &latch_id) == 1 && latch_id > 0) {
        is_snapshot = false;
    } else if (strncmp(c->req_buf, "GET /ring/snapshot.pcap", 23) == 0) {
        is_snapshot = true;
    } else {
        const char *nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
        (void)send_all_nb(c->fd, nf, strlen(nf));
        close_http_conn(ctx, epfd, c);
        return;
    }

    uint64_t payload_bytes = 0;
    c->dl_count = slab_pool_acquire_download(&ctx->pool, is_snapshot ? 0 : latch_id,
                                             30, c->dl_slices, MAX_LATCH_SLABS,
                                             &payload_bytes, mono_ms());
    if (c->dl_count == 0 && !is_snapshot) {
        const char *nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 15\r\nConnection: close\r\n\r\nLatch not found";
        (void)send_all_nb(c->fd, nf, strlen(nf));
        close_http_conn(ctx, epfd, c);
        return;
    }

    char fname[64];
    if (is_snapshot) snprintf(fname, sizeof(fname), "r3g_snapshot_%u.pcap", (unsigned)time(NULL));
    else             snprintf(fname, sizeof(fname), "r3g_latch_%u.pcap", latch_id);

    char hdr[320];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/vnd.tcpdump.pcap\r\n"
        "Content-Disposition: attachment; filename=\"%s\"\r\n"
        "Content-Length: %llu\r\n"
        "Connection: close\r\n\r\n",
        fname, (unsigned long long)(sizeof(gh) + payload_bytes));

    struct iovec iov[2] = {
        { .iov_base = hdr, .iov_len = (size_t)hlen },
        { .iov_base = &gh, .iov_len = sizeof(gh) }
    };
    if (writev(c->fd, iov, 2) < (ssize_t)(hlen + (int)sizeof(gh))) {
        close_http_conn(ctx, epfd, c);
        return;
    }

    c->kind = CONN_DOWNLOAD;
    c->hdr_sent = true;
    c->dl_idx = 0;
    c->dl_off = 0;

    struct epoll_event ev = { .events = EPOLLOUT | EPOLLRDHUP, .data.ptr = c };
    epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

static void pump_live_stream(r3g_ctx_t *ctx, int epfd, http_conn_t *c, uint64_t now_ms) {
    slab_slice_t slices[4];
    bool jumped = false;
    int n = slab_pool_acquire_stream(&ctx->pool, &c->cursor_seq, &c->cursor_off,
                                     STREAM_MAX_LAG_SLABS, slices, 4, &jumped);
    if (jumped) {
        atomic_fetch_add_explicit(&ctx->stream_drops_delta, 1U, memory_order_relaxed);
    }
    if (n <= 0) return;

    uint32_t total = 0;
    struct iovec iov[4];
    for (int i = 0; i < n; i++) {
        iov[i].iov_base = (void *)slices[i].ptr;
        iov[i].iov_len  = slices[i].len;
        total += slices[i].len;
    }

    /* Batch writev(): flush when >= 32KB OR >= 20ms elapsed */
    if (total < STREAM_BATCH_BYTES && now_ms < c->last_flush_ms + STREAM_FLUSH_MS) {
        slab_pool_release_slices(&ctx->pool, slices, n);
        return;
    }

    ssize_t w = writev(c->fd, iov, n);
    if (w < 0) {
        int err = errno;
        slab_pool_release_slices(&ctx->pool, slices, n);
        if (err != EAGAIN && err != EWOULDBLOCK) {
            close_http_conn(ctx, epfd, c);
        }
        return;
    }

    /* Advance exact zero-copy cursor across slices */
    uint32_t rem = (uint32_t)w;
    for (int i = 0; i < n && rem > 0; i++) {
        if (rem >= slices[i].len) {
            rem -= slices[i].len;
            if (slices[i].sealed) {
                c->cursor_seq = slices[i].seq + 1;
                c->cursor_off = 0;
            } else {
                c->cursor_seq = slices[i].seq;
                c->cursor_off += slices[i].len;
            }
        } else {
            c->cursor_seq = slices[i].seq;
            c->cursor_off += rem;
            rem = 0;
        }
    }
    c->last_flush_ms = now_ms;
    slab_pool_release_slices(&ctx->pool, slices, n);
}

static void pump_download(r3g_ctx_t *ctx, int epfd, http_conn_t *c) {
    if (c->dl_idx >= c->dl_count) {
        close_http_conn(ctx, epfd, c);
        return;
    }

    struct iovec iov[4];
    int niov = 0;
    for (int i = c->dl_idx; i < c->dl_count && niov < 4; i++) {
        uint32_t off = (i == c->dl_idx) ? c->dl_off : 0;
        if (off < c->dl_slices[i].len) {
            iov[niov].iov_base = (void *)(c->dl_slices[i].ptr + off);
            iov[niov].iov_len  = c->dl_slices[i].len - off;
            niov++;
        }
    }
    if (niov == 0) {
        close_http_conn(ctx, epfd, c);
        return;
    }

    ssize_t w = writev(c->fd, iov, niov);
    if (w < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) close_http_conn(ctx, epfd, c);
        return;
    }

    uint32_t rem = (uint32_t)w;
    while (c->dl_idx < c->dl_count && rem > 0) {
        uint32_t avail = c->dl_slices[c->dl_idx].len - c->dl_off;
        if (rem >= avail) {
            rem -= avail;
            c->dl_idx++;
            c->dl_off = 0;
        } else {
            c->dl_off += rem;
            rem = 0;
        }
    }
    if (c->dl_idx >= c->dl_count) {
        close_http_conn(ctx, epfd, c);
    }
}

/* ---------------- Unix Domain JSON-RPC Handler ---------------- */
static void handle_rpc_request(r3g_ctx_t *ctx, int client_fd) {
    char req[1024];
    ssize_t n = read(client_fd, req, sizeof(req) - 1);
    if (n <= 0) return;
    req[n] = '\0';

    char cmd[64] = { 0 };
    json_get_str(req, "cmd", cmd, sizeof(cmd));

    /* Allocate generous dynamic response buffer for scan tables / latch lists */
    size_t rsz = 65536;
    char *resp = malloc(rsz);
    if (!resp) return;
    size_t pos = 0;

    if (strcmp(cmd, "status") == 0) {
        uint32_t ring_s = 0, latch_s = 0, free_s = 0, latch_c = 0;
        slab_pool_stats(&ctx->pool, &ring_s, &latch_s, &free_s, &latch_c);
        pos += (size_t)snprintf(resp + pos, rsz - pos,
            "{\"ok\":true,\"version\":\"%s\",\"ifname\":\"%s\","
            "\"capturing\":%s,\"scanning\":%s,\"mode\":\"%s\","
            "\"include_ctrl\":%s,\"include_fcsfail\":%s,"
            "\"channel\":%u,\"freq\":%u,\"bw\":%u,"
            "\"is_dfs\":%s,\"no_ir\":%s,\"cpu_mode\":\"%s\","
            "\"pps\":%llu,\"bps\":%llu,\"pkts_rx\":%llu,\"bytes_rx\":%llu,"
            "\"tp_drops\":%llu,\"rx_dropped\":%llu,\"stream_drops\":%llu,"
            "\"chan_busy\":%d,\"noise\":%d,\"cpu0\":%d,\"cpu1\":%d,"
            "\"mem_total_kb\":%u,\"mem_avail_kb\":%u,"
            "\"ring_mb\":%.1f,\"latch_mb\":%.1f,\"free_mb\":%.1f,\"latch_count\":%u,"
            "\"usb3_warn\":%s,\"active_streams\":%u,\"http_port\":%d,"
            "\"last_probe_rtt_us\":%lld,\"latch_enabled\":%s,\"ignore_benign\":%s}\n",
            R3G_VERSION, ctx->ifname,
            atomic_load(&ctx->capturing) ? "true" : "false",
            atomic_load(&ctx->scanning)  ? "true" : "false",
            cap_mode_str(ctx->cap_mode),
            ctx->include_ctrl ? "true" : "false",
            ctx->include_fcsfail ? "true" : "false",
            ctx->channel, ctx->freq_mhz, ctx->bw_mhz,
            ctx->cur_is_dfs ? "true" : "false",
            ctx->cur_no_ir ? "true" : "false",
            (ctx->cpu_mode == CPU_MODE_DUALCORE) ? "dualcore" : "default",
            (unsigned long long)ctx->pps, (unsigned long long)ctx->bps,
            (unsigned long long)ctx->pkts_rx,
            (unsigned long long)ctx->bytes_rx,
            (unsigned long long)ctx->tp_drops,
            (unsigned long long)ctx->rx_dropped,
            (unsigned long long)ctx->stream_drops,
            ctx->chan_busy_pct, ctx->noise_dbm,
            ctx->cpu0_pct, ctx->cpu1_pct,
            ctx->mem_total_kb, ctx->mem_avail_kb,
            (double)ring_s * 0.25, (double)latch_s * 0.25, (double)free_s * 0.25,
            latch_c,
            ctx->usb3_emi_warn ? "true" : "false",
            ctx->active_streams, ctx->http_port,
            (long long)ctx->tracker.last_probe_rtt_us,
            ctx->tracker.latch_enabled ? "true" : "false",
            ctx->tracker.ignore_benign_reason ? "true" : "false");
    } else if (strcmp(cmd, "capture.start") == 0) {
        char mode_s[32] = "diag";
        int ch = 0, bw = 20;
        bool ctrl = false, fcs = false, reset_ring = false;
        json_get_str(req, "mode", mode_s, sizeof(mode_s));
        json_get_int(req, "channel", &ch);
        json_get_int(req, "bw", &bw);
        json_get_bool(req, "include_ctrl", &ctrl);
        json_get_bool(req, "include_fcsfail", &fcs);
        json_get_bool(req, "reset_ring", &reset_ring);

        cap_mode_t m = CAP_MODE_DIAG;
        if (strcmp(mode_s, "header") == 0)       m = CAP_MODE_HEADER;
        else if (strcmp(mode_s, "snap256") == 0) m = CAP_MODE_SNAP256;
        else if (strcmp(mode_s, "full") == 0)    m = CAP_MODE_FULL;

        if (ch > 0) r3g_lock_channel(ctx, (uint16_t)ch, (uint16_t)bw);
        r3g_set_capture_mode(ctx, m, ctrl, fcs);
        if (reset_ring) slab_pool_reset_ring(&ctx->pool);
        atomic_store(&ctx->capturing, true);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true}\n");
    } else if (strcmp(cmd, "capture.stop") == 0) {
        atomic_store(&ctx->capturing, false);
        atomic_store(&ctx->scanning, false);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true}\n");
    } else if (strcmp(cmd, "radio.lock_channel") == 0) {
        int ch = 36, bw = 20;
        json_get_int(req, "channel", &ch);
        json_get_int(req, "bw", &bw);
        int rc = r3g_lock_channel(ctx, (uint16_t)ch, (uint16_t)bw);
        pos += (size_t)snprintf(resp + pos, rsz - pos,
            "{\"ok\":%s,\"channel\":%u,\"freq\":%u,\"bw\":%u,\"is_dfs\":%s,\"no_ir\":%s,\"err\":%d}\n",
            (rc == 0) ? "true" : "false", ctx->channel, ctx->freq_mhz, ctx->bw_mhz,
            ctx->cur_is_dfs ? "true" : "false", ctx->cur_no_ir ? "true" : "false", rc);
    } else if (strcmp(cmd, "radio.scan") == 0) {
        int band = 50;
        json_get_int(req, "band", &band);
        int rc = r3g_start_scan(ctx, band);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":%s,\"band\":%d,\"err\":%d}\n",
                                (rc == 0) ? "true" : "false", band, rc);
    } else if (strcmp(cmd, "radio.scan_results") == 0) {
        uint64_t now = mono_ms();
        pthread_mutex_lock(&ctx->tracker.lock);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true,\"scanning\":%s,\"aps\":[",
                                atomic_load(&ctx->scanning) ? "true" : "false");
        bool first = true;
        for (int i = 0; i < MAX_APS && pos + 512 < rsz; i++) {
            ap_entry_t *ap = &ctx->tracker.aps[i];
            if (!ap->valid) continue;
            char bssid_s[18], esc_ssid[96];
            format_mac_str(ap->bssid, bssid_s);
            json_escape(ap->ssid, esc_ssid, sizeof(esc_ssid));
            pos += (size_t)snprintf(resp + pos, rsz - pos,
                "%s{\"bssid\":\"%s\",\"ssid\":\"%s\",\"hidden\":%s,\"channel\":%u,\"bw\":%u,"
                "\"rssi\":%d,\"noise\":%d,\"sec\":\"%s\",\"pmf\":\"%s\","
                "\"dfs\":%s,\"sta_cnt\":%u,\"util\":%u,\"age_ms\":%llu}",
                first ? "" : ",",
                bssid_s, esc_ssid, ap->hidden ? "true" : "false",
                ap->channel, ap->bw_mhz, (int)ap->rssi, (int)ap->noise,
                sec_mode_str(ap->sec), pmf_mode_str(ap->pmf),
                ap->is_dfs ? "true" : "false",
                ap->has_bss_load ? ap->sta_count : 0,
                ap->has_bss_load ? ap->chan_util_pct : 0,
                (unsigned long long)(now > ap->last_seen_ms ? now - ap->last_seen_ms : 0));
            first = false;
        }
        pos += (size_t)snprintf(resp + pos, rsz - pos, "],\"stas\":[");
        first = true;
        for (int i = 0; i < MAX_STAS && pos + 256 < rsz; i++) {
            sta_entry_t *s = &ctx->tracker.stas[i];
            if (!s->valid) continue;
            char mac_s[18], bssid_s[18];
            format_mac_str(s->mac, mac_s);
            format_mac_str(s->bssid, bssid_s);
            pos += (size_t)snprintf(resp + pos, rsz - pos,
                "%s{\"mac\":\"%s\",\"bssid\":\"%s\",\"rssi\":%d,\"random\":%s,\"pkts\":%u,\"age_ms\":%llu}",
                first ? "" : ",",
                mac_s, bssid_s, (int)s->rssi,
                s->random_mac ? "true" : "false", s->pkt_count,
                (unsigned long long)(now > s->last_seen_ms ? now - s->last_seen_ms : 0));
            first = false;
        }
        pos += (size_t)snprintf(resp + pos, rsz - pos, "]}\n");
        pthread_mutex_unlock(&ctx->tracker.lock);
    } else if (strcmp(cmd, "latch.list") == 0) {
        pthread_mutex_lock(&ctx->pool.lock);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true,\"latches\":[");
        bool first = true;
        for (int i = 0; i < MAX_LATCHES && pos + 512 < rsz; i++) {
            latch_record_t *lr = &ctx->pool.latches[i];
            if (!lr->active) continue;
            char bssid_s[18], sta_s[18], esc_sum[256];
            format_mac_str(lr->bssid, bssid_s);
            format_mac_str(lr->sta, sta_s);
            json_escape(lr->summary, esc_sum, sizeof(esc_sum));
            pos += (size_t)snprintf(resp + pos, rsz - pos,
                "%s{\"id\":%u,\"ts\":%u,\"pending\":%s,\"pinned\":%s,\"type\":\"%s\","
                "\"reason\":%u,\"rssi\":%d,\"channel\":%u,\"bw\":%u,"
                "\"bssid\":\"%s\",\"sta\":\"%s\",\"bytes\":%llu,\"pkts\":%u,"
                "\"summary\":\"%s\",\"notes\":%u}",
                first ? "" : ",",
                lr->id, lr->trigger_ts,
                lr->pending ? "true" : "false", lr->pinned ? "true" : "false",
                latch_type_str(lr->primary_type), lr->reason_code, (int)lr->rssi,
                lr->channel, lr->bw_mhz, bssid_s, sta_s,
                (unsigned long long)lr->total_bytes, lr->total_pkts,
                esc_sum, lr->note_count);
            first = false;
        }
        pos += (size_t)snprintf(resp + pos, rsz - pos, "]}\n");
        pthread_mutex_unlock(&ctx->pool.lock);
    } else if (strcmp(cmd, "latch.snapshot") == 0) {
        int sec = 30;
        json_get_int(req, "sec", &sec);
        uint32_t id = slab_pool_manual_snapshot(&ctx->pool, (uint32_t)sec,
                                                ctx->channel, ctx->bw_mhz, mono_ms());
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":%s,\"id\":%u}\n",
                                (id > 0) ? "true" : "false", id);
    } else if (strcmp(cmd, "latch.pin") == 0) {
        int id = 0; bool pin = true;
        json_get_int(req, "id", &id);
        json_get_bool(req, "pin", &pin);
        int rc = slab_pool_pin_latch(&ctx->pool, (uint32_t)id, pin);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":%s,\"err\":%d}\n",
                                (rc == 0) ? "true" : "false", rc);
    } else if (strcmp(cmd, "latch.clear") == 0) {
        int id = 0; bool all = false;
        json_get_int(req, "id", &id);
        json_get_bool(req, "all", &all);
        int c = slab_pool_clear_latch(&ctx->pool, (uint32_t)id, all);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true,\"cleared\":%d}\n", c);
    } else if (strcmp(cmd, "latch.config") == 0) {
        bool en = ctx->tracker.latch_enabled, ign = ctx->tracker.ignore_benign_reason;
        bool fonly = ctx->tracker.filter_target_only;
        char bs[32] = { 0 }, ss[32] = { 0 };
        json_get_bool(req, "enabled", &en);
        json_get_bool(req, "ignore_benign", &ign);
        json_get_bool(req, "filter_target", &fonly);
        bool has_b = json_get_str(req, "bssid", bs, sizeof(bs));
        bool has_s = json_get_str(req, "sta", ss, sizeof(ss));

        pthread_mutex_lock(&ctx->tracker.lock);
        ctx->tracker.latch_enabled = en;
        ctx->tracker.ignore_benign_reason = ign;
        ctx->tracker.filter_target_only = fonly;
        if (has_b) {
            ctx->tracker.has_target_bssid = (parse_mac_str(bs, ctx->tracker.target_bssid) == 0);
        }
        if (has_s) {
            ctx->tracker.has_target_sta = (parse_mac_str(ss, ctx->tracker.target_sta) == 0);
            ctx->tracker.target_sta_last_ms = mono_ms();
            ctx->tracker.target_sta_silence_alerted = false;
        }
        pthread_mutex_unlock(&ctx->tracker.lock);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true}\n");
    } else if (strcmp(cmd, "trigger.probe") == 0) {
        char bs[32] = { 0 }, ssid[33] = { 0 }, err[160] = { 0 };
        int cnt = 3;
        uint8_t bssid[6];
        json_get_str(req, "bssid", bs, sizeof(bs));
        json_get_str(req, "ssid", ssid, sizeof(ssid));
        json_get_int(req, "count", &cnt);
        int rc = (parse_mac_str(bs, bssid) == 0)
                 ? inject_probe_req(ctx, bssid, ssid, (uint8_t)cnt, err, sizeof(err))
                 : (snprintf(err, sizeof(err), "Invalid BSSID"), -EINVAL);
        char esc_err[200]; json_escape(err, esc_err, sizeof(esc_err));
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":%s,\"error\":\"%s\"}\n",
                                (rc == 0) ? "true" : "false", esc_err);
    } else if (strcmp(cmd, "trigger.deauth") == 0) {
        char bs[32] = { 0 }, ss[32] = { 0 }, err[192] = { 0 };
        int ch = 0;
        bool auth = false, expert = false, pmf_warn = false;
        uint8_t bssid[6], sta[6];
        json_get_str(req, "bssid", bs, sizeof(bs));
        json_get_str(req, "sta", ss, sizeof(ss));
        json_get_int(req, "channel", &ch);
        json_get_bool(req, "authorized", &auth);
        json_get_bool(req, "expert", &expert);
        int rc;
        if (parse_mac_str(bs, bssid) != 0 || parse_mac_str(ss, sta) != 0) {
            snprintf(err, sizeof(err), "Invalid BSSID or STA MAC format");
            rc = -EINVAL;
        } else {
            rc = inject_deauth(ctx, bssid, sta, (uint16_t)ch, auth, expert,
                               &pmf_warn, err, sizeof(err));
        }
        char esc_err[240]; json_escape(err, esc_err, sizeof(esc_err));
        pos += (size_t)snprintf(resp + pos, rsz - pos,
                                "{\"ok\":%s,\"pmf_warning\":%s,\"error\":\"%s\"}\n",
                                (rc == 0) ? "true" : "false",
                                pmf_warn ? "true" : "false", esc_err);
    } else if (strcmp(cmd, "cpu.mode") == 0) {
        char ms[32] = "default";
        json_get_str(req, "mode", ms, sizeof(ms));
        cpu_mode_t nm = (strcmp(ms, "dualcore") == 0) ? CPU_MODE_DUALCORE : CPU_MODE_DEFAULT;
        ctx->cpu_mode = nm;
        atomic_store(&ctx->req_cpu_mode, (int)nm + 1);
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":true,\"cpu_mode\":\"%s\"}\n",
                                (nm == CPU_MODE_DUALCORE) ? "dualcore" : "default");
    } else {
        pos += (size_t)snprintf(resp + pos, rsz - pos, "{\"ok\":false,\"error\":\"unknown cmd\"}\n");
    }

    size_t sent = 0;
    while (sent < pos) {
        ssize_t w = write(client_fd, resp + sent, pos - sent);
        if (w <= 0) break;
        sent += (size_t)w;
    }
    free(resp);
}

/* ---------------- Control + HTTP Epoll Thread (Core 0: CPU0/1) ---------------- */
static int open_unix_server(const char *path) {
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    snprintf(su.sun_path, sizeof(su.sun_path), "%s", path);
    if (bind(fd, (struct sockaddr *)&su, sizeof(su)) < 0 || listen(fd, 8) < 0) {
        close(fd);
        return -1;
    }
    chmod(path, 0666);
    set_nonblock(fd);
    return fd;
}

static int open_http_server(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 8) < 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

void *ctrl_http_thread(void *arg) {
    r3g_ctx_t *ctx = (r3g_ctx_t *)arg;

    /* Pin Control + HTTP I/O Thread strictly to Core 0 (CPU0, CPU1) */
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(0, &cpuset);
    CPU_SET(1, &cpuset);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(cpuset), &cpuset);

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    int unix_fd = open_unix_server(R3G_SOCK_PATH);
    int http_fd = open_http_server(ctx->http_port);
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);

    struct itimerspec its = {
        .it_interval = { .tv_sec = 1, .tv_nsec = 0 },
        .it_value    = { .tv_sec = 1, .tv_nsec = 0 }
    };
    timerfd_settime(tfd, 0, &its, NULL);

    struct epoll_event ev;
    if (unix_fd >= 0) {
        ev.events = EPOLLIN; ev.data.ptr = &unix_fd;
        epoll_ctl(epfd, EPOLL_CTL_ADD, unix_fd, &ev);
    }
    if (http_fd >= 0) {
        ev.events = EPOLLIN; ev.data.ptr = &http_fd;
        epoll_ctl(epfd, EPOLL_CTL_ADD, http_fd, &ev);
    }
    if (tfd >= 0) {
        ev.events = EPOLLIN; ev.data.ptr = &tfd;
        epoll_ctl(epfd, EPOLL_CTL_ADD, tfd, &ev);
    }

    http_conn_t conns[HTTP_MAX_CONNS];
    for (int i = 0; i < HTTP_MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].fd = -1;
    }

    struct epoll_event events[MAX_EPOLL_EVENTS];

    while (atomic_load(&ctx->running)) {
        int timeout_ms = (ctx->active_streams > 0) ? 20 : 200;
        int nfds = epoll_wait(epfd, events, MAX_EPOLL_EVENTS, timeout_ms);
        uint64_t now = mono_ms();

        for (int i = 0; i < nfds; i++) {
            void *tag = events[i].data.ptr;
            if (tag == &unix_fd) {
                for (;;) {
                    int cfd = accept(unix_fd, NULL, NULL);
                    if (cfd < 0) break;
                    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
                    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                    handle_rpc_request(ctx, cfd);
                    close(cfd);
                }
            } else if (tag == &http_fd) {
                for (;;) {
                    int cfd = accept(http_fd, NULL, NULL);
                    if (cfd < 0) break;
                    set_nonblock(cfd);
                    int one = 1;
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                    int slot = -1;
                    for (int k = 0; k < HTTP_MAX_CONNS; k++) {
                        if (conns[k].fd < 0) { slot = k; break; }
                    }
                    if (slot < 0) {
                        close(cfd);
                    } else {
                        conns[slot].fd = cfd;
                        conns[slot].kind = CONN_REQ_READ;
                        conns[slot].req_len = 0;
                        ev.events = EPOLLIN | EPOLLRDHUP;
                        ev.data.ptr = &conns[slot];
                        epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &ev);
                    }
                }
            } else if (tag == &tfd) {
                uint64_t exp = 0;
                (void)read(tfd, &exp, sizeof(exp));

                uint32_t dp = atomic_exchange_explicit(&ctx->pkts_rx_delta, 0U, memory_order_relaxed);
                uint32_t db = atomic_exchange_explicit(&ctx->bytes_rx_delta, 0U, memory_order_relaxed);
                uint32_t ds = atomic_exchange_explicit(&ctx->pkts_stored_delta, 0U, memory_order_relaxed);
                uint32_t dd = atomic_exchange_explicit(&ctx->stream_drops_delta, 0U, memory_order_relaxed);
                ctx->pkts_rx      += dp;
                ctx->bytes_rx     += db;
                ctx->pkts_stored  += ds;
                ctx->stream_drops += dd;
                ctx->pps = dp;
                ctx->bps = (uint64_t)db * 8ULL;

                update_cpu_mem_stats(ctx);
                if (!atomic_load(&ctx->scanning)) {
                    (void)nl_get_survey(ctx->ifname, &ctx->chan_busy_pct, &ctx->noise_dbm);
                }
                slab_pool_tick_latches(&ctx->pool, now);
                tracker_tick_1s(ctx, now);
                update_leds(ctx);
            } else {
                http_conn_t *c = (http_conn_t *)tag;
                if (events[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                    close_http_conn(ctx, epfd, c);
                    continue;
                }
                if (c->kind == CONN_REQ_READ && (events[i].events & EPOLLIN)) {
                    ssize_t r = read(c->fd, c->req_buf + c->req_len,
                                     sizeof(c->req_buf) - 1 - c->req_len);
                    if (r <= 0) {
                        close_http_conn(ctx, epfd, c);
                    } else {
                        c->req_len += (size_t)r;
                        c->req_buf[c->req_len] = '\0';
                        if (strstr(c->req_buf, "\r\n\r\n") || strstr(c->req_buf, "\n\n")) {
                            start_http_response(ctx, epfd, c);
                        }
                    }
                } else if (c->kind == CONN_DOWNLOAD && (events[i].events & EPOLLOUT)) {
                    pump_download(ctx, epfd, c);
                }
            }
        }

        /* Pump all active zero-copy live streams (20ms / 32KB writev coalescing) */
        if (ctx->active_streams > 0) {
            for (int k = 0; k < HTTP_MAX_CONNS; k++) {
                if (conns[k].fd >= 0 && conns[k].kind == CONN_LIVE_STREAM) {
                    pump_live_stream(ctx, epfd, &conns[k], now);
                }
            }
        }
    }

    for (int k = 0; k < HTTP_MAX_CONNS; k++) close_http_conn(ctx, epfd, &conns[k]);
    if (unix_fd >= 0) { close(unix_fd); unlink(R3G_SOCK_PATH); }
    if (http_fd >= 0) close(http_fd);
    if (tfd >= 0) close(tfd);
    if (epfd >= 0) close(epfd);
    return NULL;
}
