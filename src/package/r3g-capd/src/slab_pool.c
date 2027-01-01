#include "r3g_capd.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

static uint32_t alloc_free_slab_locked(slab_pool_t *p);

static void release_slab_locked(slab_pool_t *p, uint32_t id) {
    if (id >= p->total_slabs) return;
    slab_t *s = &p->slabs[id];
    uint32_t prev = atomic_fetch_sub_explicit(&s->refcount, 1, memory_order_acq_rel);
    if (prev == 1) {
        s->used = 0;
        s->pkt_count = 0;
        s->in_ring = false;
        s->sealed = false;
        s->first_ts = 0;
        s->last_ts = 0;
        s->first_ms = 0;
        s->last_ms = 0;
        if (p->free_top < p->total_slabs) {
            p->free_stack[p->free_top++] = id;
        }
    }
}

static void evict_oldest_ring_slab_locked(slab_pool_t *p) {
    if (p->ring_count == 0) return;
    uint32_t id = p->ring_ids[p->ring_head];
    p->ring_head = (p->ring_head + 1) % p->total_slabs;
    p->ring_count--;
    slab_t *s = &p->slabs[id];
    s->in_ring = false;
    s->sealed = true;
    release_slab_locked(p, id);
}

static void evict_lru_latch_locked(slab_pool_t *p) {
    int victim = -1;
    uint32_t oldest_id = UINT32_MAX;
    for (int i = 0; i < MAX_LATCHES; i++) {
        latch_record_t *lr = &p->latches[i];
        if (!lr->active || lr->pending || lr->pinned) continue;
        if (lr->id < oldest_id) {
            oldest_id = lr->id;
            victim = i;
        }
    }
    if (victim < 0) return;

    latch_record_t *lr = &p->latches[victim];
    for (uint32_t j = 0; j < lr->slab_count; j++) {
        release_slab_locked(p, lr->slab_ids[j]);
        if (p->latch_slabs_used > 0) p->latch_slabs_used--;
    }
    memset(lr, 0, sizeof(*lr));
}

static uint32_t alloc_free_slab_locked(slab_pool_t *p) {
    while (p->ring_count >= p->ring_max_slabs && p->ring_count > 1) {
        evict_oldest_ring_slab_locked(p);
    }
    while (p->free_top == 0 && p->ring_count > 1) {
        evict_oldest_ring_slab_locked(p);
    }
    while (p->free_top == 0 && p->latch_slabs_used > 0) {
        uint32_t before = p->latch_slabs_used;
        evict_lru_latch_locked(p);
        if (p->latch_slabs_used == before) break;
    }
    if (p->free_top == 0) {
        return UINT32_MAX;
    }
    uint32_t id = p->free_stack[--p->free_top];
    slab_t *s = &p->slabs[id];
    s->used = 0;
    s->pkt_count = 0;
    s->seq = ++p->next_seq;
    s->first_ts = 0;
    s->last_ts = 0;
    s->first_ms = 0;
    s->last_ms = 0;
    s->in_ring = true;
    s->sealed = false;
    atomic_store_explicit(&s->refcount, 1, memory_order_release);

    uint32_t tail = (p->ring_head + p->ring_count) % p->total_slabs;
    p->ring_ids[tail] = id;
    p->ring_count++;
    return id;
}

int slab_pool_init(slab_pool_t *p, uint32_t total_mb, uint32_t ring_mb, uint32_t latch_mb) {
    memset(p, 0, sizeof(*p));
    if (total_mb < 4) total_mb = 4;
    if (ring_mb >= total_mb) ring_mb = (total_mb * 2) / 3;
    if (latch_mb > total_mb - ring_mb) latch_mb = total_mb - ring_mb;

    uint32_t n = (total_mb * 1024U * 1024U) / SLAB_SIZE;
    p->total_slabs = n;
    p->ring_max_slabs = (ring_mb * 1024U * 1024U) / SLAB_SIZE;
    p->latch_max_slabs = (latch_mb * 1024U * 1024U) / SLAB_SIZE;
    if (p->ring_max_slabs < 4) p->ring_max_slabs = 4;
    if (p->latch_max_slabs < 2) p->latch_max_slabs = 2;

    pthread_mutex_init(&p->lock, NULL);

    p->slabs = calloc(n, sizeof(slab_t));
    p->ring_ids = calloc(n, sizeof(uint32_t));
    p->free_stack = calloc(n, sizeof(uint32_t));
    if (!p->slabs || !p->ring_ids || !p->free_stack) {
        slab_pool_destroy(p);
        return -ENOMEM;
    }

    /* Single contiguous page-aligned allocation to prevent heap fragmentation */
    void *arena = NULL;
    size_t arena_bytes = (size_t)n * SLAB_SIZE;
    if (posix_memalign(&arena, 4096, arena_bytes) != 0 || !arena) {
        slab_pool_destroy(p);
        return -ENOMEM;
    }

    for (uint32_t i = 0; i < n; i++) {
        p->slabs[i].id = i;
        p->slabs[i].data = (uint8_t *)arena + ((size_t)i * SLAB_SIZE);
        atomic_init(&p->slabs[i].refcount, 0);
        p->free_stack[p->free_top++] = n - 1 - i;
    }

    p->next_latch_id = 1;
    p->cur_slab = alloc_free_slab_locked(p);
    return (p->cur_slab == UINT32_MAX) ? -ENOMEM : 0;
}

void slab_pool_destroy(slab_pool_t *p) {
    if (!p) return;
    if (p->slabs && p->slabs[0].data) {
        free(p->slabs[0].data);
    }
    free(p->slabs);
    free(p->ring_ids);
    free(p->free_stack);
    pthread_mutex_destroy(&p->lock);
    memset(p, 0, sizeof(*p));
}

void slab_pool_reset_ring(slab_pool_t *p) {
    pthread_mutex_lock(&p->lock);
    while (p->ring_count > 0) {
        evict_oldest_ring_slab_locked(p);
    }
    p->cur_slab = alloc_free_slab_locked(p);
    pthread_mutex_unlock(&p->lock);
}

int slab_pool_append(slab_pool_t *p, uint32_t ts_sec, uint32_t ts_usec,
                     const uint8_t *pkt, uint32_t incl_len, uint32_t orig_len,
                     uint64_t now_ms) {
    if (incl_len > PCAP_SNAPLEN) incl_len = PCAP_SNAPLEN;
    uint32_t need = (uint32_t)sizeof(pcap_rec_hdr_t) + incl_len;
    if (need > SLAB_SIZE) return -EINVAL;

    pthread_mutex_lock(&p->lock);

    /* Evict ring slabs older than SLAB_RING_MAX_SEC (60s) */
    while (p->ring_count > 1) {
        slab_t *oldest = &p->slabs[p->ring_ids[p->ring_head]];
        if (oldest->sealed && oldest->last_ms > 0 &&
            now_ms > oldest->last_ms + (uint64_t)SLAB_RING_MAX_SEC * 1000ULL) {
            evict_oldest_ring_slab_locked(p);
        } else {
            break;
        }
    }

    slab_t *cur = (p->cur_slab != UINT32_MAX) ? &p->slabs[p->cur_slab] : NULL;
    /* Rotate slab when full OR at 1-second boundary so latch windows stay tight */
    bool time_slice = (cur && cur->used > 0 && cur->first_ms > 0 && now_ms >= cur->first_ms + 1000ULL);
    if (!cur || cur->used + need > SLAB_SIZE || time_slice) {
        if (cur) cur->sealed = true;
        p->cur_slab = alloc_free_slab_locked(p);
        if (p->cur_slab == UINT32_MAX) {
            pthread_mutex_unlock(&p->lock);
            return -ENOSPC;
        }
        cur = &p->slabs[p->cur_slab];
    }

    pcap_rec_hdr_t hdr;
    hdr.ts_sec   = ts_sec;
    hdr.ts_usec  = ts_usec;
    hdr.incl_len = incl_len;
    hdr.orig_len = orig_len;

    memcpy(cur->data + cur->used, &hdr, sizeof(hdr));
    memcpy(cur->data + cur->used + sizeof(hdr), pkt, incl_len);
    cur->used += need;
    cur->pkt_count++;
    if (cur->first_ts == 0) {
        cur->first_ts = ts_sec;
        cur->first_ms = now_ms;
    }
    cur->last_ts = ts_sec;
    cur->last_ms = now_ms;

    pthread_mutex_unlock(&p->lock);
    return 0;
}

static void finalize_latch_locked(slab_pool_t *p, latch_record_t *lr) {
    /* Zero-copy pin every ring slab overlapping [window_start_ms, end_ms] */
    lr->slab_count = 0;
    lr->total_bytes = 0;
    lr->total_pkts = 0;

    for (uint32_t i = 0; i < p->ring_count; i++) {
        uint32_t idx = (p->ring_head + i) % p->total_slabs;
        uint32_t sid = p->ring_ids[idx];
        slab_t *s = &p->slabs[sid];
        if (s->used == 0) continue;
        if (s->last_ms < lr->window_start_ms) continue;
        if (s->first_ms > lr->end_ms) continue;
        if (lr->slab_count >= MAX_LATCH_SLABS) break;

        while (p->latch_slabs_used >= p->latch_max_slabs) {
            uint32_t before = p->latch_slabs_used;
            evict_lru_latch_locked(p);
            if (p->latch_slabs_used == before) break;
        }
        if (p->latch_slabs_used >= p->latch_max_slabs) break;

        /* Seal active slab so future writes never mutate latched bytes */
        if (sid == p->cur_slab && !s->sealed) {
            s->sealed = true;
            p->cur_slab = alloc_free_slab_locked(p);
        }

        atomic_fetch_add_explicit(&s->refcount, 1, memory_order_acq_rel);
        lr->slab_ids[lr->slab_count++] = sid;
        lr->total_bytes += s->used;
        lr->total_pkts  += s->pkt_count;
        p->latch_slabs_used++;
    }
    lr->pending = false;
}

static int find_free_latch_slot_locked(slab_pool_t *p) {
    for (int i = 0; i < MAX_LATCHES; i++) {
        if (!p->latches[i].active) return i;
    }
    evict_lru_latch_locked(p);
    for (int i = 0; i < MAX_LATCHES; i++) {
        if (!p->latches[i].active) return i;
    }
    return -1;
}

uint32_t slab_pool_arm_latch(slab_pool_t *p, latch_event_type_t type,
                             uint32_t pre_ms, uint32_t post_ms,
                             uint16_t channel, uint16_t bw_mhz,
                             uint16_t reason_code, int8_t rssi,
                             const uint8_t bssid[6], const uint8_t sta[6],
                             const char *summary, uint64_t now_ms) {
    pthread_mutex_lock(&p->lock);

    /* If a latch is already pending within the same window, merge note into it */
    for (int i = 0; i < MAX_LATCHES; i++) {
        latch_record_t *lr = &p->latches[i];
        if (lr->active && lr->pending) {
            if (lr->note_count < MAX_LATCH_EVENTS) {
                latch_event_note_t *n = &lr->notes[lr->note_count++];
                n->ts_sec = (uint32_t)time(NULL);
                n->type = type;
                n->code = reason_code;
                n->rssi = rssi;
                if (bssid) memcpy(n->bssid, bssid, 6);
                if (sta)   memcpy(n->sta, sta, 6);
                snprintf(n->detail, sizeof(n->detail), "%s", summary ? summary : "");
            }
            if (now_ms + post_ms > lr->end_ms && now_ms + post_ms <= lr->trigger_ms + 20000ULL) {
                lr->end_ms = now_ms + post_ms;
            }
            uint32_t id = lr->id;
            pthread_mutex_unlock(&p->lock);
            return id;
        }
    }

    int slot = find_free_latch_slot_locked(p);
    if (slot < 0) {
        pthread_mutex_unlock(&p->lock);
        return 0;
    }

    latch_record_t *lr = &p->latches[slot];
    memset(lr, 0, sizeof(*lr));
    lr->id = p->next_latch_id++;
    lr->active = true;
    lr->pending = (post_ms > 0);
    lr->trigger_ts = (uint32_t)time(NULL);
    lr->trigger_ms = now_ms;
    lr->window_start_ms = (now_ms > pre_ms) ? (now_ms - pre_ms) : 0;
    lr->end_ms = now_ms + post_ms;
    lr->channel = channel;
    lr->bw_mhz = bw_mhz;
    lr->primary_type = type;
    lr->reason_code = reason_code;
    lr->rssi = rssi;
    if (bssid) memcpy(lr->bssid, bssid, 6);
    if (sta)   memcpy(lr->sta, sta, 6);
    snprintf(lr->summary, sizeof(lr->summary), "%s", summary ? summary : "");

    latch_event_note_t *n = &lr->notes[0];
    n->ts_sec = lr->trigger_ts;
    n->type = type;
    n->code = reason_code;
    n->rssi = rssi;
    if (bssid) memcpy(n->bssid, bssid, 6);
    if (sta)   memcpy(n->sta, sta, 6);
    snprintf(n->detail, sizeof(n->detail), "%s", summary ? summary : "");
    lr->note_count = 1;

    if (!lr->pending) {
        finalize_latch_locked(p, lr);
    }

    uint32_t id = lr->id;
    pthread_mutex_unlock(&p->lock);
    if (post_ms == 0) {
        slab_pool_write_meta_json(p, R3G_LATCH_JSON_PATH);
    }
    return id;
}

void slab_pool_tick_latches(slab_pool_t *p, uint64_t now_ms) {
    bool changed = false;
    pthread_mutex_lock(&p->lock);
    for (int i = 0; i < MAX_LATCHES; i++) {
        latch_record_t *lr = &p->latches[i];
        if (lr->active && lr->pending && now_ms >= lr->end_ms) {
            finalize_latch_locked(p, lr);
            changed = true;
        }
    }
    pthread_mutex_unlock(&p->lock);
    if (changed) {
        slab_pool_write_meta_json(p, R3G_LATCH_JSON_PATH);
    }
}

uint32_t slab_pool_manual_snapshot(slab_pool_t *p, uint32_t window_sec,
                                   uint16_t channel, uint16_t bw_mhz, uint64_t now_ms) {
    if (window_sec == 0 || window_sec > 60) window_sec = 30;
    return slab_pool_arm_latch(p, LATCH_EVT_MANUAL, window_sec * 1000U, 0,
                               channel, bw_mhz, 0, 0, NULL, NULL,
                               "Manual 30s Snapshot", now_ms);
}

int slab_pool_pin_latch(slab_pool_t *p, uint32_t latch_id, bool pin) {
    int rc = -ENOENT;
    pthread_mutex_lock(&p->lock);
    uint32_t pinned_cnt = 0;
    for (int i = 0; i < MAX_LATCHES; i++) {
        if (p->latches[i].active && p->latches[i].pinned) pinned_cnt++;
    }
    for (int i = 0; i < MAX_LATCHES; i++) {
        latch_record_t *lr = &p->latches[i];
        if (lr->active && lr->id == latch_id) {
            if (pin && !lr->pinned && pinned_cnt >= MAX_LATCH_PINNED) {
                rc = -ENOSPC;
            } else {
                lr->pinned = pin;
                rc = 0;
            }
            break;
        }
    }
    pthread_mutex_unlock(&p->lock);
    if (rc == 0) slab_pool_write_meta_json(p, R3G_LATCH_JSON_PATH);
    return rc;
}

int slab_pool_clear_latch(slab_pool_t *p, uint32_t latch_id, bool clear_all) {
    int cleared = 0;
    pthread_mutex_lock(&p->lock);
    for (int i = 0; i < MAX_LATCHES; i++) {
        latch_record_t *lr = &p->latches[i];
        if (!lr->active) continue;
        if (!clear_all && lr->id != latch_id) continue;
        if (clear_all && lr->pinned) continue;
        for (uint32_t j = 0; j < lr->slab_count; j++) {
            release_slab_locked(p, lr->slab_ids[j]);
            if (p->latch_slabs_used > 0) p->latch_slabs_used--;
        }
        memset(lr, 0, sizeof(*lr));
        cleared++;
    }
    pthread_mutex_unlock(&p->lock);
    slab_pool_write_meta_json(p, R3G_LATCH_JSON_PATH);
    return cleared;
}

void slab_pool_write_meta_json(slab_pool_t *p, const char *path) {
    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *fp = fopen(tmp, "w");
    if (!fp) return;

    pthread_mutex_lock(&p->lock);
    fprintf(fp, "{\"latches\":[");
    bool first = true;
    for (int i = 0; i < MAX_LATCHES; i++) {
        latch_record_t *lr = &p->latches[i];
        if (!lr->active) continue;
        char bssid_s[18], sta_s[18];
        format_mac_str(lr->bssid, bssid_s);
        format_mac_str(lr->sta, sta_s);
        fprintf(fp,
            "%s{\"id\":%u,\"ts\":%u,\"pending\":%s,\"pinned\":%s,"
            "\"type\":\"%s\",\"reason\":%u,\"rssi\":%d,"
            "\"channel\":%u,\"bw\":%u,\"bssid\":\"%s\",\"sta\":\"%s\","
            "\"bytes\":%llu,\"pkts\":%u,\"summary\":\"%s\",\"notes\":%u}",
            first ? "" : ",",
            lr->id, lr->trigger_ts,
            lr->pending ? "true" : "false",
            lr->pinned ? "true" : "false",
            latch_type_str(lr->primary_type),
            lr->reason_code, (int)lr->rssi,
            lr->channel, lr->bw_mhz, bssid_s, sta_s,
            (unsigned long long)lr->total_bytes, lr->total_pkts,
            lr->summary, lr->note_count);
        first = false;
    }
    fprintf(fp, "]}\n");
    pthread_mutex_unlock(&p->lock);

    fclose(fp);
    rename(tmp, path);
}

void slab_pool_stats(slab_pool_t *p, uint32_t *ring_slabs, uint32_t *latch_slabs,
                     uint32_t *free_slabs, uint32_t *latch_count) {
    pthread_mutex_lock(&p->lock);
    if (ring_slabs)  *ring_slabs  = p->ring_count;
    if (latch_slabs) *latch_slabs = p->latch_slabs_used;
    if (free_slabs)  *free_slabs  = p->free_top;
    if (latch_count) {
        uint32_t c = 0;
        for (int i = 0; i < MAX_LATCHES; i++) {
            if (p->latches[i].active) c++;
        }
        *latch_count = c;
    }
    pthread_mutex_unlock(&p->lock);
}

int slab_pool_acquire_stream(slab_pool_t *p, uint64_t *cursor_seq, uint32_t *cursor_off,
                             uint32_t max_lag_slabs, slab_slice_t *out, int max_slices,
                             bool *jumped) {
    if (jumped) *jumped = false;
    int count = 0;

    pthread_mutex_lock(&p->lock);
    if (p->ring_count == 0) {
        pthread_mutex_unlock(&p->lock);
        return 0;
    }

    uint32_t newest_idx = (p->ring_head + p->ring_count - 1) % p->total_slabs;
    slab_t *newest = &p->slabs[p->ring_ids[newest_idx]];
    slab_t *oldest = &p->slabs[p->ring_ids[p->ring_head]];

    /* First connect: start cleanly at current write tail */
    if (*cursor_seq == 0) {
        *cursor_seq = newest->seq;
        *cursor_off = newest->used;
        pthread_mutex_unlock(&p->lock);
        return 0;
    }

    /* Slow client protection: if evicted or lagged > max_lag_slabs behind head, fast-forward */
    if (*cursor_seq < oldest->seq ||
        (newest->seq > *cursor_seq && (newest->seq - *cursor_seq) > max_lag_slabs)) {
        if (jumped) *jumped = true;
        *cursor_seq = newest->seq;
        *cursor_off = newest->used;
        pthread_mutex_unlock(&p->lock);
        return 0;
    }

    uint32_t start_off = *cursor_off;
    for (uint32_t i = 0; i < p->ring_count && count < max_slices; i++) {
        uint32_t sid = p->ring_ids[(p->ring_head + i) % p->total_slabs];
        slab_t *s = &p->slabs[sid];
        if (s->seq < *cursor_seq) continue;

        uint32_t off = (s->seq == *cursor_seq) ? start_off : 0;
        if (off < s->used) {
            atomic_fetch_add_explicit(&s->refcount, 1, memory_order_acq_rel);
            out[count].slab_id = sid;
            out[count].seq     = s->seq;
            out[count].ptr     = s->data + off;
            out[count].len     = s->used - off;
            out[count].sealed  = s->sealed;
            count++;
        } else if (s->seq == *cursor_seq && s->sealed) {
            /* Current slab fully sent and sealed -> advance to next sequence */
            *cursor_seq = s->seq + 1;
            *cursor_off = 0;
            start_off = 0;
        }
    }

    pthread_mutex_unlock(&p->lock);
    return count;
}

int slab_pool_acquire_download(slab_pool_t *p, uint32_t latch_id, uint32_t snapshot_sec,
                               slab_slice_t *out, int max_slices, uint64_t *total_bytes,
                               uint64_t now_ms) {
    int count = 0;
    uint64_t bytes = 0;
    pthread_mutex_lock(&p->lock);

    if (latch_id > 0) {
        for (int i = 0; i < MAX_LATCHES; i++) {
            latch_record_t *lr = &p->latches[i];
            if (!lr->active || lr->id != latch_id) continue;
            for (uint32_t j = 0; j < lr->slab_count && count < max_slices; j++) {
                uint32_t sid = lr->slab_ids[j];
                slab_t *s = &p->slabs[sid];
                if (s->used == 0) continue;
                atomic_fetch_add_explicit(&s->refcount, 1, memory_order_acq_rel);
                out[count].slab_id = sid;
                out[count].seq     = s->seq;
                out[count].ptr     = s->data;
                out[count].len     = s->used;
                out[count].sealed  = true;
                bytes += s->used;
                count++;
            }
            break;
        }
    } else {
        /* Zero-copy snapshot of last snapshot_sec seconds from rolling ring */
        uint64_t cutoff = (now_ms > (uint64_t)snapshot_sec * 1000ULL)
                          ? (now_ms - (uint64_t)snapshot_sec * 1000ULL) : 0;
        for (uint32_t i = 0; i < p->ring_count && count < max_slices; i++) {
            uint32_t sid = p->ring_ids[(p->ring_head + i) % p->total_slabs];
            slab_t *s = &p->slabs[sid];
            if (s->used == 0 || s->last_ms < cutoff) continue;
            atomic_fetch_add_explicit(&s->refcount, 1, memory_order_acq_rel);
            out[count].slab_id = sid;
            out[count].seq     = s->seq;
            out[count].ptr     = s->data;
            out[count].len     = s->used;
            out[count].sealed  = s->sealed;
            bytes += s->used;
            count++;
        }
    }

    pthread_mutex_unlock(&p->lock);
    if (total_bytes) *total_bytes = bytes;
    return count;
}

void slab_pool_release_slices(slab_pool_t *p, const slab_slice_t *slices, int count) {
    if (count <= 0) return;
    pthread_mutex_lock(&p->lock);
    for (int i = 0; i < count; i++) {
        release_slab_locked(p, slices[i].slab_id);
    }
    pthread_mutex_unlock(&p->lock);
}
