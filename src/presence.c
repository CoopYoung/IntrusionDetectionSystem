#include "ids.h"

#include <stdio.h>
#include <string.h>

int read_iface_mac(const char *iface, uint8_t mac[6]) {
    char path[160];
    char line[64];
    FILE *f;
    if (!iface || !iface[0] || !mac)
        return -1;
    snprintf(path, sizeof(path), "/sys/class/net/%.64s/address", iface);
    f = fopen(path, "r");
    if (!f)
        return -1;
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return parse_mac(line, mac) ? 0 : -1;
}

int presence_build_probe(uint8_t *out, size_t cap, const uint8_t src_mac[6], uint32_t tpa) {
    uint8_t *a;
    if (!out || !src_mac || cap < 42)
        return -1;
    memset(out, 0, 42);
    memset(out, 0xff, 6);
    memcpy(out + 6, src_mac, 6);
    out[12] = 0x08;
    out[13] = 0x06;
    a = out + 14;
    a[1] = 1;
    a[2] = 0x08;
    a[4] = 6;
    a[5] = 4;
    a[7] = 1;
    memcpy(a + 8, src_mac, 6);
    memcpy(a + 24, &tpa, 4);
    return 42;
}

static void send_probe(struct ids_state *st) {
    uint8_t frame[64];
    int n;
    if (!st->pcap || !st->have_host_mac || !st->gateway_ip)
        return;
    n = presence_build_probe(frame, sizeof(frame), st->host_mac, st->gateway_ip);
    if (n < 0)
        return;
    if (pcap_inject(st->pcap, frame, (size_t)n) < 0)
        fprintf(stderr, "arp probe: %s\n", pcap_geterr(st->pcap));
}

static void device_label(const struct device *d, char *out, size_t out_len) {
    char ip[64];
    ip_to_str(d->ip, ip, sizeof(ip));
    if (d->hostname[0])
        snprintf(out, out_len, "%s (%s)", ip, d->hostname);
    else
        snprintf(out, out_len, "%s", ip);
}

void presence_on_gateway_reply(struct ids_state *st, time_t now) {
    char ip[64];
    char msg[160];
    if (!st || !st->gateway_ip)
        return;
    st->gw_reply_since_probe = 1;
    st->gw_misses = 0;
    if (!st->gateway_down)
        return;
    st->gateway_down = 0;
    ip_to_str(st->gateway_ip, ip, sizeof(ip));
    snprintf(msg, sizeof(msg), "Gateway %s answered ARP", ip);
    alert_emit(st, ALERT_GATEWAY_UP, st->gateway_ip, msg, now);
    db_log_event(st, now, st->gateway_ip, "gateway", msg);
}

void presence_note_seen(struct ids_state *st, struct device *d, time_t now) {
    char label[140];
    char msg[192];
    if (!st || !d)
        return;
    d->seen_this_run = 1;
    if (!d->offline_alerted || !d->watched || ids_in_learning(st, now))
        return;
    d->offline_alerted = 0;
    device_label(d, label, sizeof(label));
    snprintf(msg, sizeof(msg), "Watched device %s is back", label);
    alert_emit(st, ALERT_DEVICE_ONLINE, d->ip, msg, now);
    db_log_event(st, now, d->ip, "online", msg);
}

static void check_watched(struct ids_state *st, time_t now) {
    if (ids_in_learning(st, now))
        return;
    for (int i = 0; i < st->ndevices; i++) {
        struct device *d = &st->devices[i];
        char label[140];
        char msg[192];
        if (!d->used || !d->watched || !d->seen_this_run || d->offline_alerted)
            continue;
        if (now < d->last_seen || now - d->last_seen < IDS_WATCH_QUIET_SEC)
            continue;
        d->offline_alerted = 1;
        device_label(d, label, sizeof(label));
        snprintf(msg, sizeof(msg), "Watched device %s went quiet", label);
        alert_emit(st, ALERT_DEVICE_OFFLINE, d->ip, msg, now);
        db_log_event(st, now, d->ip, "offline", msg);
    }
}

void presence_tick(struct ids_state *st, time_t now) {
    char ip[64];
    char msg[160];
    if (!st)
        return;
    check_watched(st, now);
    if (!st->gateway_ip)
        return;
    if (st->last_gw_probe == 0) {
        send_probe(st);
        st->last_gw_probe = now;
        st->gw_reply_since_probe = 0;
        return;
    }
    if (now < st->last_gw_probe || now - st->last_gw_probe < IDS_ARP_PROBE_SEC)
        return;
    if (st->gw_reply_since_probe)
        st->gw_misses = 0;
    else if (st->gw_misses < 1000)
        st->gw_misses++;
    st->gw_reply_since_probe = 0;
    if (st->gw_misses >= IDS_GATEWAY_MISS_MAX && !st->gateway_down) {
        st->gateway_down = 1;
        ip_to_str(st->gateway_ip, ip, sizeof(ip));
        snprintf(msg, sizeof(msg), "Gateway %s did not answer ARP", ip);
        alert_emit(st, ALERT_GATEWAY_DOWN, st->gateway_ip, msg, now);
        db_log_event(st, now, st->gateway_ip, "gateway", msg);
    }
    send_probe(st);
    st->last_gw_probe = now;
}
