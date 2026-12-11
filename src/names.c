#include "ids.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int name_is_wpad(const char *qname) {
    size_t n = 0;
    if (!qname)
        return 0;
    while (qname[n] && qname[n] != '.')
        n++;
    return n == 4 && strncasecmp(qname, "wpad", 4) == 0;
}

static void fold_copy(char *dst, size_t dst_len, const char *src) {
    size_t i = 0;
    if (!dst || dst_len == 0)
        return;
    if (!src)
        src = "";
    while (src[i] && i + 1 < dst_len) {
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

int badname_load(struct ids_state *st, const char *path) {
    FILE *f;
    char line[IDS_BAD_NAME_LEN + 32];
    if (!st || !path || !path[0])
        return -1;
    f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "bad-name list %s: %s\n", path, "cannot open");
        return -1;
    }
    st->nbad_names = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        char *end;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '#' || *p == '\0' || *p == '\n')
            continue;
        end = p + strlen(p);
        while (end > p && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' '))
            end--;
        *end = '\0';
        if (!p[0])
            continue;
        if (st->nbad_names >= IDS_BAD_NAMES) {
            fprintf(stderr, "bad-name list truncated at %d\n", IDS_BAD_NAMES);
            break;
        }
        fold_copy(st->bad_names[st->nbad_names], IDS_BAD_NAME_LEN, p);
        if (st->bad_names[st->nbad_names][0])
            st->nbad_names++;
    }
    fclose(f);
    fprintf(stderr, "loaded %d bad DNS name%s\n", st->nbad_names, st->nbad_names == 1 ? "" : "s");
    return 0;
}

int badname_match(const struct ids_state *st, const char *qname) {
    char folded[256];
    size_t ql;
    if (!st || !qname || !qname[0] || st->nbad_names <= 0)
        return 0;
    fold_copy(folded, sizeof(folded), qname);
    ql = strlen(folded);
    for (int i = 0; i < st->nbad_names; i++) {
        size_t bl = strlen(st->bad_names[i]);
        if (bl == 0 || ql < bl)
            continue;
        if (ql == bl && strcmp(folded, st->bad_names[i]) == 0)
            return 1;
        if (ql > bl && folded[ql - bl - 1] == '.' && strcmp(folded + (ql - bl), st->bad_names[i]) == 0)
            return 1;
    }
    return 0;
}

static int nbns_read_name(const uint8_t *msg, size_t len, size_t off,
                          char *out, size_t out_len, size_t *next) {
    unsigned lab;
    char raw[16];
    int n;
    size_t p;
    if (!msg || off >= len || !out || out_len == 0)
        return -1;
    lab = msg[off];
    if (lab != 32 || off + 34 > len)
        return dns_read_name(msg, len, off, out, out_len, next);
    for (int i = 0; i < 16; i++) {
        int hi = (int)msg[off + 1 + 2 * i] - 'A';
        int lo = (int)msg[off + 1 + 2 * i + 1] - 'A';
        if (hi < 0 || hi > 15 || lo < 0 || lo > 15)
            return -1;
        raw[i] = (char)((hi << 4) | lo);
    }
    n = 15;
    while (n > 0 && (raw[n - 1] == ' ' || raw[n - 1] == '\0'))
        n--;
    if ((size_t)n >= out_len)
        n = (int)out_len - 1;
    memcpy(out, raw, (size_t)n);
    out[n] = '\0';
    p = off + 33;
    while (p < len) {
        if (msg[p] == 0) {
            if (next)
                *next = p + 1;
            return 0;
        }
        if ((msg[p] & 0xc0) == 0xc0) {
            if (next)
                *next = p + 2;
            return 0;
        }
        if (p + 1u + msg[p] >= len)
            return -1;
        p += 1u + msg[p];
    }
    return -1;
}

static int response_bit(const uint8_t *msg, size_t len) {
    return len >= 12 && (msg[2] & 0x80) != 0;
}

static int first_name(const uint8_t *msg, size_t len, int nbns, char *out, size_t out_len) {
    unsigned qd;
    if (!msg || len < 12)
        return -1;
    qd = ((unsigned)msg[4] << 8) | msg[5];
    if (qd < 1)
        return -1;
    if (nbns)
        return nbns_read_name(msg, len, 12, out, out_len, NULL);
    return dns_read_name(msg, len, 12, out, out_len, NULL);
}

static int recent_query(struct ids_state *st, const char *name, time_t now) {
    for (int i = 0; i < IDS_NAME_SLOTS; i++) {
        struct name_slot *s = &st->names[i];
        if (!s->used || !s->is_query)
            continue;
        if (now < s->ts || now - s->ts > IDS_NAME_WINDOW_SEC)
            continue;
        if (strcasecmp(s->name, name) == 0)
            return 1;
    }
    return 0;
}

static int other_reply(struct ids_state *st, const char *name, const uint8_t *mac, time_t now) {
    for (int i = 0; i < IDS_NAME_SLOTS; i++) {
        struct name_slot *s = &st->names[i];
        if (!s->used || s->is_query)
            continue;
        if (now < s->ts || now - s->ts > IDS_NAME_WINDOW_SEC)
            continue;
        if (strcasecmp(s->name, name) != 0)
            continue;
        if (mac && mac_equal(s->mac, mac))
            continue;
        return 1;
    }
    return 0;
}

static void remember_name(struct ids_state *st, const char *name, const uint8_t *mac,
                          time_t now, int is_query) {
    struct name_slot *slot = NULL;
    struct name_slot *oldest = NULL;
    for (int i = 0; i < IDS_NAME_SLOTS; i++) {
        struct name_slot *s = &st->names[i];
        if (!s->used) {
            if (!slot)
                slot = s;
            continue;
        }
        if (s->is_query == is_query && strcasecmp(s->name, name) == 0 &&
            (!mac || mac_equal(s->mac, mac))) {
            s->ts = now;
            return;
        }
        if (!oldest || s->ts < oldest->ts)
            oldest = s;
    }
    if (!slot)
        slot = oldest;
    if (!slot)
        return;
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    slot->is_query = is_query;
    slot->ts = now;
    snprintf(slot->name, sizeof(slot->name), "%.47s", name);
    if (mac)
        memcpy(slot->mac, mac, 6);
}

void names_handle(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                  const uint8_t *payload, size_t len, time_t now, int nbns) {
    char name[48];
    char ip[64];
    char msg[192];
    int response;
    const char *kind = nbns ? "NBNS" : "LLMNR";
    const uint8_t *mac = eth_src;
    if (!st || !payload)
        return;
    if (first_name(payload, len, nbns, name, sizeof(name)) != 0 || !name[0])
        return;
    for (char *p = name; *p; p++)
        *p = (char)tolower((unsigned char)*p);
    response = response_bit(payload, len);
    if (!response) {
        remember_name(st, name, mac, now, 1);
        if (name_is_wpad(name)) {
            ip_to_str(src_ip, ip, sizeof(ip));
            snprintf(msg, sizeof(msg), "%s query for wpad from %s", kind, ip);
            alert_emit(st, ALERT_WPAD, src_ip ? src_ip : mac_key(mac), msg, now);
        }
        return;
    }
    if (name_is_wpad(name)) {
        int from_gw = st->have_gateway_mac && mac && mac_equal(mac, st->gateway_mac);
        if (!from_gw) {
            ip_to_str(src_ip, ip, sizeof(ip));
            snprintf(msg, sizeof(msg), "%s answer for wpad from %s", kind, ip);
            alert_emit(st, ALERT_WPAD, src_ip ? src_ip : (mac ? mac_key(mac) : 0), msg, now);
        }
    }
    if (!recent_query(st, name, now)) {
        ip_to_str(src_ip, ip, sizeof(ip));
        snprintf(msg, sizeof(msg), "Unsolicited %s reply for %.40s from %s", kind, name, ip);
        alert_emit(st, ALERT_NAME_REPLY, src_ip ? src_ip : (mac ? mac_key(mac) : 0), msg, now);
    } else if (other_reply(st, name, mac, now)) {
        ip_to_str(src_ip, ip, sizeof(ip));
        snprintf(msg, sizeof(msg), "Conflicting %s reply for %.40s from %s", kind, name, ip);
        alert_emit(st, ALERT_NAME_REPLY, src_ip ? src_ip : (mac ? mac_key(mac) : 0), msg, now);
    }
    remember_name(st, name, mac, now, 0);
}
