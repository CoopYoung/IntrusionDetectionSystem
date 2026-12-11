#include "ids.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

int dns_read_name(const uint8_t *msg, size_t msg_len, size_t offset,
                  char *out, size_t out_len, size_t *next) {
    size_t pos = offset;
    size_t outp = 0;
    int jumps = 0;
    int jumped = 0;
    size_t end = offset;
    if (!msg || !out || out_len == 0)
        return -1;
    out[0] = '\0';
    while (pos < msg_len && jumps < 16) {
        uint8_t lab = msg[pos];
        if (lab == 0) {
            if (!jumped)
                end = pos + 1;
            if (outp > 0 && out[outp - 1] == '.')
                out[outp - 1] = '\0';
            if (next)
                *next = end;
            return 0;
        }
        if ((lab & 0xc0) == 0xc0) {
            if (pos + 1 >= msg_len)
                return -1;
            size_t ptr = ((size_t)(lab & 0x3f) << 8) | msg[pos + 1];
            if (ptr >= msg_len)
                return -1;
            if (!jumped)
                end = pos + 2;
            jumped = 1;
            pos = ptr;
            jumps++;
            continue;
        }
        if (lab & 0xc0)
            return -1;
        pos++;
        if (lab > 63 || pos + lab > msg_len)
            return -1;
        if (outp != 0) {
            if (outp + 1 >= out_len)
                return -1;
            out[outp++] = '.';
        }
        if (outp + lab >= out_len)
            return -1;
        memcpy(out + outp, msg + pos, lab);
        outp += lab;
        out[outp] = '\0';
        pos += lab;
    }
    return -1;
}

int dns_first_question(const uint8_t *msg, size_t msg_len, char *out, size_t out_len) {
    if (!msg || msg_len < 12)
        return -1;
    unsigned qd = ((unsigned)msg[4] << 8) | msg[5];
    if (qd < 1)
        return -1;
    size_t next = 0;
    return dns_read_name(msg, msg_len, 12, out, out_len, &next);
}

static int name_is_hostname(const char *n) {
    size_t len;
    if (!n || !n[0] || n[0] == '_')
        return 0;
    if (strstr(n, "._"))
        return 0;
    len = strlen(n);
    if (len > 63)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)n[i];
        if (c < 32 || c == 127)
            return 0;
    }
    return 1;
}

static int consider_name(char *best, size_t best_len, const char *name) {
    if (!name_is_hostname(name))
        return 0;
    /* Prefer a bare host.local over the first service-adjacent label. */
    int better = best[0] == '\0';
    if (!better && strstr(name, ".local") && !strstr(best, ".local"))
        better = 1;
    if (better)
        snprintf(best, best_len, "%s", name);
    return 1;
}

int dns_hostname(const uint8_t *msg, size_t msg_len, char *out, size_t out_len) {
    if (!msg || msg_len < 12 || !out || out_len == 0)
        return -1;
    out[0] = '\0';
    unsigned counts[4];
    counts[0] = ((unsigned)msg[4] << 8) | msg[5];
    counts[1] = ((unsigned)msg[6] << 8) | msg[7];
    counts[2] = ((unsigned)msg[8] << 8) | msg[9];
    counts[3] = ((unsigned)msg[10] << 8) | msg[11];
    size_t pos = 12;
    for (int sec = 0; sec < 4; sec++) {
        for (unsigned i = 0; i < counts[sec]; i++) {
            char name[256];
            size_t next = 0;
            if (dns_read_name(msg, msg_len, pos, name, sizeof(name), &next) != 0)
                return out[0] ? 0 : -1;
            consider_name(out, out_len, name);
            pos = next;
            if (sec == 0) {
                if (pos + 4 > msg_len)
                    return out[0] ? 0 : -1;
                pos += 4;
            } else {
                if (pos + 10 > msg_len)
                    return out[0] ? 0 : -1;
                unsigned rdlen = ((unsigned)msg[pos + 8] << 8) | msg[pos + 9];
                pos += 10;
                if (pos + rdlen > msg_len)
                    return out[0] ? 0 : -1;
                pos += rdlen;
            }
        }
    }
    return out[0] ? 0 : -1;
}

static int service_type_of(const char *instance, char *type, size_t type_len) {
    const char *mark;
    const char *local;
    size_t n;
    if (!instance || !type || type_len == 0)
        return -1;
    mark = strstr(instance, "._");
    if (!mark || !mark[1])
        return -1;
    mark++;
    local = strstr(mark, ".local");
    n = local ? (size_t)(local - mark) : strlen(mark);
    if (n == 0 || n >= type_len)
        return -1;
    memcpy(type, mark, n);
    type[n] = '\0';
    return 0;
}

static void instance_label(const char *instance, char *name, size_t name_len) {
    const char *dot;
    size_t n;
    if (!name || name_len == 0)
        return;
    name[0] = '\0';
    if (!instance)
        return;
    dot = strchr(instance, '.');
    n = dot ? (size_t)(dot - instance) : strlen(instance);
    if (n >= name_len)
        n = name_len - 1;
    memcpy(name, instance, n);
    name[n] = '\0';
}

static void note_mdns_service(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                              const char *instance, unsigned port, time_t now) {
    char type[64];
    char label[48];
    if (service_type_of(instance, type, sizeof(type)) != 0)
        return;
    instance_label(instance, label, sizeof(label));
    if (!label[0] || label[0] == '_')
        return;
    inventory_add_service(st, src_ip, eth_src, label, type, port, now, 1);
}

static void mdns_services(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                          const uint8_t *msg, size_t msg_len, time_t now) {
    unsigned counts[4];
    size_t pos;
    if (!msg || msg_len < 12 || !ip_is_host(src_ip))
        return;
    counts[0] = ((unsigned)msg[4] << 8) | msg[5];
    counts[1] = ((unsigned)msg[6] << 8) | msg[7];
    counts[2] = ((unsigned)msg[8] << 8) | msg[9];
    counts[3] = ((unsigned)msg[10] << 8) | msg[11];
    pos = 12;
    for (int sec = 0; sec < 4; sec++) {
        for (unsigned i = 0; i < counts[sec]; i++) {
            char name[256];
            size_t next = 0;
            unsigned type = 0, rdlen = 0;
            if (dns_read_name(msg, msg_len, pos, name, sizeof(name), &next) != 0)
                return;
            pos = next;
            if (sec == 0) {
                if (pos + 4 > msg_len)
                    return;
                pos += 4;
                continue;
            }
            if (pos + 10 > msg_len)
                return;
            type = ((unsigned)msg[pos] << 8) | msg[pos + 1];
            rdlen = ((unsigned)msg[pos + 8] << 8) | msg[pos + 9];
            pos += 10;
            if (pos + rdlen > msg_len)
                return;
            if (type == 12) {
                char target[256];
                size_t tend = 0;
                if (dns_read_name(msg, msg_len, pos, target, sizeof(target), &tend) == 0)
                    note_mdns_service(st, eth_src, src_ip, target, 0, now);
            } else if (type == 33 && rdlen >= 6) {
                unsigned port = ((unsigned)msg[pos + 4] << 8) | msg[pos + 5];
                note_mdns_service(st, eth_src, src_ip, name, port, now);
            }
            pos += rdlen;
        }
    }
}

void mdns_handle(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                 const uint8_t *payload, size_t len, time_t now) {
    char host[64];
    int is_new = 0, conflict = 0;
    (void)conflict;
    if (dns_hostname(payload, len, host, sizeof(host)) == 0) {
        struct device *d = inventory_observe(st, src_ip, eth_src, host, now, &is_new, &conflict);
        if (!d)
            inventory_set_hostname_mac(st, eth_src, host, now);
        if (is_new && !ids_in_learning(st, now)) {
            char ip[64];
            char msg[256];
            ip_to_str(src_ip, ip, sizeof(ip));
            snprintf(msg, sizeof(msg), "New device %s (%s) via mDNS", ip, host);
            alert_emit(st, ALERT_NEW_DEVICE, src_ip, msg, now);
        }
    }
    mdns_services(st, eth_src, src_ip, payload, len, now);
}
