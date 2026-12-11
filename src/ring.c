#include "ids.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void put_le16(FILE *f, unsigned v) {
    unsigned char b[2];
    b[0] = (unsigned char)(v & 0xff);
    b[1] = (unsigned char)((v >> 8) & 0xff);
    fwrite(b, 1, 2, f);
}

static void put_le32(FILE *f, unsigned v) {
    unsigned char b[4];
    b[0] = (unsigned char)(v & 0xff);
    b[1] = (unsigned char)((v >> 8) & 0xff);
    b[2] = (unsigned char)((v >> 16) & 0xff);
    b[3] = (unsigned char)((v >> 24) & 0xff);
    fwrite(b, 1, 4, f);
}

int ring_init(struct ids_state *st) {
    if (!st->ring_on)
        return 0;
    if (!st->ring_dir[0]) {
        st->ring_on = 0;
        return 0;
    }
    if (mkdir(st->ring_dir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "pcap ring disabled, mkdir %s: %s\n", st->ring_dir, strerror(errno));
        st->ring_on = 0;
        return 0;
    }
    st->ring_slots = calloc(IDS_RING_SLOTS, sizeof(*st->ring_slots));
    if (!st->ring_slots) {
        fprintf(stderr, "pcap ring disabled, out of memory\n");
        st->ring_on = 0;
        return 0;
    }
    st->ring_head = 0;
    st->ring_count = 0;
    return 0;
}

void ring_free(struct ids_state *st) {
    free(st->ring_slots);
    st->ring_slots = NULL;
    st->ring_count = 0;
    st->ring_head = 0;
}

void ring_push(struct ids_state *st, const uint8_t *frame, size_t caplen,
               time_t ts_sec, uint32_t ts_usec) {
    struct ring_slot *slot;
    size_t n;
    if (!st->ring_on || !st->ring_slots || !frame || caplen == 0)
        return;
    slot = &st->ring_slots[st->ring_head % IDS_RING_SLOTS];
    n = caplen > IDS_RING_SLOT_MAX ? IDS_RING_SLOT_MAX : caplen;
    slot->ts_sec = (uint32_t)ts_sec;
    slot->ts_usec = ts_usec;
    slot->orig_len = (uint32_t)caplen;
    slot->len = (uint32_t)n;
    memcpy(slot->data, frame, n);
    st->ring_head = (st->ring_head + 1) % IDS_RING_SLOTS;
    if (st->ring_count < IDS_RING_SLOTS)
        st->ring_count++;
}

static int count_rings(const char *dir) {
    DIR *d = opendir(dir);
    struct dirent *de;
    int n = 0;
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "alert-", 6) == 0)
            n++;
    }
    closedir(d);
    return n;
}

static int unlink_oldest(const char *dir) {
    DIR *d = opendir(dir);
    struct dirent *de;
    char best[768];
    time_t best_mt = 0;
    int have = 0;
    if (!d)
        return 0;
    best[0] = '\0';
    while ((de = readdir(d)) != NULL) {
        char path[768];
        struct stat st;
        if (strncmp(de->d_name, "alert-", 6) != 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (stat(path, &st) != 0)
            continue;
        if (!have || st.st_mtime < best_mt) {
            best_mt = st.st_mtime;
            snprintf(best, sizeof(best), "%s", path);
            have = 1;
        }
    }
    closedir(d);
    if (!have)
        return 0;
    unlink(best);
    return 1;
}

static void ring_prune(struct ids_state *st) {
    int guard = 0;
    int max_files = st->ring_max_files > 0 ? st->ring_max_files : 1;
    while (count_rings(st->ring_dir) >= max_files && guard < 1000) {
        if (!unlink_oldest(st->ring_dir))
            break;
        guard++;
    }
}

void ring_dump(struct ids_state *st, const char *type, time_t ts) {
    char path[768];
    FILE *f;
    unsigned start;
    unsigned i;
    static unsigned seq;
    if (!st->ring_on || !st->ring_slots || st->ring_count == 0 || !st->ring_dir[0])
        return;
    ring_prune(st);
    snprintf(path, sizeof(path), "%s/alert-%lld-%u-%s.pcap",
             st->ring_dir, (long long)ts, seq++, type ? type : "ALERT");
    f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "pcap ring %s: %s\n", path, strerror(errno));
        return;
    }
    put_le32(f, 0xa1b2c3d4);
    put_le16(f, 2);
    put_le16(f, 4);
    put_le32(f, 0);
    put_le32(f, 0);
    put_le32(f, IDS_RING_SLOT_MAX);
    put_le32(f, 1); /* DLT_EN10MB */
    start = (st->ring_head + IDS_RING_SLOTS - st->ring_count) % IDS_RING_SLOTS;
    for (i = 0; i < st->ring_count; i++) {
        struct ring_slot *slot = &st->ring_slots[(start + i) % IDS_RING_SLOTS];
        put_le32(f, slot->ts_sec);
        put_le32(f, slot->ts_usec);
        put_le32(f, slot->len);
        put_le32(f, slot->orig_len);
        fwrite(slot->data, 1, slot->len, f);
    }
    if (fclose(f) != 0)
        fprintf(stderr, "pcap ring close %s: %s\n", path, strerror(errno));
}
