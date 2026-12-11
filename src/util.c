#include "ids.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct ids_state *ids_state_new(void) {
    struct ids_state *st = calloc(1, sizeof(*st));
    if (!st)
        return NULL;
    snprintf(st->iface, sizeof(st->iface), "%s", IDS_DEFAULT_IFACE);
    snprintf(st->dbpath, sizeof(st->dbpath), "%s", IDS_DEFAULT_DB);
    snprintf(st->dashboard_dir, sizeof(st->dashboard_dir), "%s", IDS_DEFAULT_DASHBOARD);
    snprintf(st->bind_addr, sizeof(st->bind_addr), "%s", IDS_DEFAULT_BIND);
    snprintf(st->ring_dir, sizeof(st->ring_dir), "%s", IDS_DEFAULT_RING);
    st->learn_sec = IDS_DEFAULT_LEARN_SEC;
    st->http_port = IDS_DEFAULT_HTTP_PORT;
    st->packet_retain_sec = IDS_PACKET_RETAIN_SEC;
    st->packet_max_rows = IDS_PACKET_MAX_ROWS;
    st->dns_max_rows = IDS_DNS_MAX_ROWS;
    st->ring_max_files = IDS_RING_MAX_FILES;
    st->ring_on = 1;
    st->http_fd = -1;
    st->pcap_fd = -1;
    st->mirror_fd = -1;
    st->stats.start = time(NULL);
    return st;
}

void ids_state_free(struct ids_state *st) {
    if (!st)
        return;
    http_close(st);
    if (st->pcap) {
        pcap_close(st->pcap);
        st->pcap = NULL;
    }
    if (st->mirror) {
        pcap_close(st->mirror);
        st->mirror = NULL;
    }
    ring_free(st);
    db_close(st);
    free(st);
}

int buf_init(struct buf *b, size_t cap) {
    if (cap < 1)
        cap = 1;
    b->data = malloc(cap);
    if (!b->data)
        return -1;
    b->data[0] = '\0';
    b->len = 0;
    b->cap = cap;
    return 0;
}

void buf_free(struct buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void buf_clear(struct buf *b) {
    b->len = 0;
    if (b->data && b->cap)
        b->data[0] = '\0';
}

int buf_reserve(struct buf *b, size_t need) {
    if (need <= b->cap)
        return 0;
    size_t ncap = b->cap ? b->cap : 64;
    while (ncap < need) {
        if (ncap > (SIZE_MAX / 2))
            return -1;
        ncap *= 2;
    }
    char *p = realloc(b->data, ncap);
    if (!p)
        return -1;
    b->data = p;
    b->cap = ncap;
    return 0;
}

int buf_append(struct buf *b, const void *src, size_t n) {
    if (buf_reserve(b, b->len + n + 1) != 0)
        return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

int buf_printf(struct buf *b, const char *fmt, ...) {
    va_list ap, aq;
    va_start(ap, fmt);
    va_copy(aq, ap);
    int need = vsnprintf(NULL, 0, fmt, aq);
    va_end(aq);
    if (need < 0) {
        va_end(ap);
        return -1;
    }
    if (buf_reserve(b, b->len + (size_t)need + 1) != 0) {
        va_end(ap);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)need + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)need;
    return 0;
}

int json_escape_append(struct buf *b, const char *s) {
    if (!s)
        s = "";
    if (buf_append(b, "\"", 1) != 0)
        return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        char tmp[8];
        int n;
        switch (*p) {
        case '\\': n = snprintf(tmp, sizeof(tmp), "\\\\"); break;
        case '"': n = snprintf(tmp, sizeof(tmp), "\\\""); break;
        case '\n': n = snprintf(tmp, sizeof(tmp), "\\n"); break;
        case '\r': n = snprintf(tmp, sizeof(tmp), "\\r"); break;
        case '\t': n = snprintf(tmp, sizeof(tmp), "\\t"); break;
        default:
            if (*p < 0x20)
                n = snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
            else {
                if (buf_append(b, p, 1) != 0)
                    return -1;
                continue;
            }
            break;
        }
        if (n < 0 || buf_append(b, tmp, (size_t)n) != 0)
            return -1;
    }
    return buf_append(b, "\"", 1);
}

int mac_equal(const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, 6) == 0;
}

int mac_is_zero(const uint8_t *mac) {
    static const uint8_t z[6];
    return memcmp(mac, z, 6) == 0;
}

int mac_is_local(const uint8_t *mac) {
    return (mac[0] & 0x02) != 0;
}

void mac_to_str(const uint8_t *mac, char *out, size_t out_len) {
    snprintf(out, out_len, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int parse_mac(const char *s, uint8_t *mac) {
    unsigned int b[6];
    if (!s)
        return 0;
    if (sscanf(s, "%x:%x:%x:%x:%x:%x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return 0;
    for (int i = 0; i < 6; i++) {
        if (b[i] > 0xff)
            return 0;
        mac[i] = (uint8_t)b[i];
    }
    return 1;
}

void ip_to_str(uint32_t ip, char *out, size_t out_len) {
    struct in_addr a;
    a.s_addr = ip;
    if (!inet_ntop(AF_INET, &a, out, out_len))
        snprintf(out, out_len, "?");
}

int parse_ip(const char *s, uint32_t *ip) {
    struct in_addr a;
    if (!s || inet_pton(AF_INET, s, &a) != 1)
        return 0;
    *ip = a.s_addr;
    return 1;
}

int ip_is_host(uint32_t ip) {
    uint32_t h = ntohl(ip);
    if (h == 0)
        return 0;
    if (h >= 0xe0000000u)
        return 0;
    return 1;
}

void format_time(time_t t, char *out, size_t out_len) {
    struct tm tm;
    if (t <= 0) {
        snprintf(out, out_len, "-");
        return;
    }
    localtime_r(&t, &tm);
    if (strftime(out, out_len, "%Y-%m-%d %H:%M:%S", &tm) == 0)
        snprintf(out, out_len, "-");
}

void ids_copy_name(char *dst, size_t dst_len, const char *src) {
    size_t j = 0;
    if (!dst || dst_len == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    for (size_t i = 0; src[i] && j + 1 < dst_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 32 || c == 127)
            continue;
        dst[j++] = (char)c;
    }
    dst[j] = '\0';
}

uint32_t mac_key(const uint8_t *mac) {
    uint32_t k = 0;
    memcpy(&k, mac, 4);
    k ^= ((uint32_t)mac[4] << 16) ^ ((uint32_t)mac[5] << 8);
    return k;
}

int sweep_hit(struct sweep_bucket *slots, int nslots, const uint8_t *mac,
              time_t now, int window_sec, int threshold) {
    struct sweep_bucket *free_slot = NULL;
    struct sweep_bucket *oldest = &slots[0];
    for (int i = 0; i < nslots; i++) {
        struct sweep_bucket *b = &slots[i];
        if (!b->used) {
            if (!free_slot)
                free_slot = b;
            continue;
        }
        if (!oldest->used || b->start < oldest->start)
            oldest = b;
        if (!mac_equal(b->mac, mac))
            continue;
        if (now < b->start || now - b->start >= window_sec) {
            b->start = now;
            b->count = 1;
            b->alerted = 0;
            return 0;
        }
        b->count++;
        if (!b->alerted && b->count >= threshold) {
            b->alerted = 1;
            return 1;
        }
        return 0;
    }
    struct sweep_bucket *b = free_slot ? free_slot : oldest;
    memset(b, 0, sizeof(*b));
    b->used = 1;
    memcpy(b->mac, mac, 6);
    b->start = now;
    b->count = 1;
    if (threshold <= 1) {
        b->alerted = 1;
        return 1;
    }
    return 0;
}

int ids_in_learning(const struct ids_state *st, time_t now) {
    if (st->had_baseline)
        return 0;
    if (st->learn_sec <= 0)
        return 0;
    if (now < st->stats.start)
        return 1;
    return (now - st->stats.start) < st->learn_sec;
}

const char *alert_type_name(int type) {
    static const char *names[] = {
        "MAC_CONFLICT",
        "NEW_DEVICE",
        "GRAT_ARP",
        "GATEWAY_CLAIM",
        "UNSOLICITED_REPLY",
        "ROGUE_DHCP",
        "ARP_SWEEP",
        "DHCP_SWEEP",
        "SYN_SCAN",
        "NEW_LISTENER",
        "DNS_QUERY",
        "SYN_FLOOD",
        "PORT_SCAN",
        "ANOMALY",
        "GATEWAY_DOWN",
        "GATEWAY_UP",
        "DEVICE_OFFLINE",
        "DEVICE_ONLINE",
        "IPV6_RA",
        "NAME_REPLY",
        "WPAD",
        "DARK_PROBE",
        "MAC_BURST",
        "UPNP",
        "BAD_DNS",
        "CLEARTEXT",
        "SERVICE_CONFLICT"
    };
    if (type < 0 || type >= ALERT_TYPE_COUNT)
        return "UNKNOWN";
    return names[type];
}
