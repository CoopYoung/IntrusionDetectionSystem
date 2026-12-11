#include "ids.h"

#include <stdio.h>
#include <string.h>

static struct flow_rec *flow_slot(struct ids_state *st, uint32_t src, uint32_t dst,
                                  uint16_t sport, uint16_t dport, uint8_t proto, time_t now) {
    struct flow_rec *free_slot = NULL;
    struct flow_rec *oldest = NULL;
    for (int i = 0; i < IDS_MAX_FLOWS; i++) {
        struct flow_rec *f = &st->flows[i];
        if (!f->used) {
            if (!free_slot)
                free_slot = f;
            continue;
        }
        if (f->src == src && f->dst == dst && f->sport == sport &&
            f->dport == dport && f->proto == proto)
            return f;
        if (!oldest || f->last_seen < oldest->last_seen)
            oldest = f;
    }
    struct flow_rec *f = free_slot;
    if (!f) {
        if (!st->flows_full_warned) {
            fprintf(stderr, "flow table full (%d), reusing the oldest row\n", IDS_MAX_FLOWS);
            st->flows_full_warned = 1;
        }
        f = oldest;
        if (!f)
            return NULL;
    } else {
        st->nflows++;
    }
    memset(f, 0, sizeof(*f));
    f->used = 1;
    f->src = src;
    f->dst = dst;
    f->sport = sport;
    f->dport = dport;
    f->proto = proto;
    f->first_seen = now;
    f->last_seen = now;
    f->dirty = 1;
    return f;
}

static int remember_port(struct scan_track *s, uint16_t port) {
    for (int i = 0; i < s->nports; i++) {
        if (s->ports[i] == port)
            return 0;
    }
    if (s->nports >= IDS_SCAN_PORTS)
        return 0;
    s->ports[s->nports++] = port;
    s->unique_ports++;
    return 1;
}

static int remember_host(struct scan_track *s, uint32_t host) {
    for (int i = 0; i < s->nhosts; i++) {
        if (s->hosts[i] == host)
            return 0;
    }
    if (s->nhosts >= IDS_SCAN_HOSTS)
        return 0;
    s->hosts[s->nhosts++] = host;
    s->unique_hosts++;
    return 1;
}

static void note_syn(struct ids_state *st, uint32_t src, uint32_t dst, uint16_t dport, time_t now) {
    struct scan_track *slot = NULL;
    struct scan_track *free_slot = NULL;
    struct scan_track *oldest = NULL;
    for (int i = 0; i < IDS_MAX_SCANS; i++) {
        struct scan_track *s = &st->scans[i];
        if (!s->used) {
            if (!free_slot)
                free_slot = s;
            continue;
        }
        if (s->src == src) {
            slot = s;
            break;
        }
        if (!oldest || s->start < oldest->start)
            oldest = s;
    }
    if (!slot) {
        slot = free_slot ? free_slot : oldest;
        if (!slot)
            return;
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->src = src;
        slot->start = now;
    } else if (now < slot->start || now - slot->start >= IDS_SYN_WINDOW_SEC) {
        uint32_t keep = slot->src;
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->src = keep;
        slot->start = now;
    }
    remember_port(slot, dport);
    remember_host(slot, dst);
    if (slot->alerted)
        return;
    if (slot->unique_ports < IDS_SYN_PORT_MIN && slot->unique_hosts < IDS_SYN_HOST_MIN)
        return;
    char ip[64];
    char msg[256];
    ip_to_str(src, ip, sizeof(ip));
    snprintf(msg, sizeof(msg), "SYN scan from %s (%d ports, %d hosts)",
             ip, slot->unique_ports, slot->unique_hosts);
    alert_emit(st, ALERT_SYN_SCAN, src, msg, now);
    slot->alerted = 1;
}

static void note_listener(struct ids_state *st, uint32_t ip, uint16_t port, time_t now) {
    if (port == 0 || !ip_is_host(ip))
        return;
    for (int i = 0; i < st->nlisteners; i++) {
        struct listener *l = &st->listeners[i];
        if (!l->used || l->ip != ip || l->port != port)
            continue;
        if (!l->alerted && !ids_in_learning(st, now)) {
            char ips[64];
            char msg[256];
            ip_to_str(ip, ips, sizeof(ips));
            snprintf(msg, sizeof(msg), "New service %s:%u answered a connection",
                     ips, (unsigned)port);
            if (alert_emit(st, ALERT_NEW_LISTENER, ip, msg, now))
                l->alerted = 1;
        }
        return;
    }
    if (st->nlisteners >= IDS_MAX_LISTENERS) {
        if (!st->listeners_full_warned) {
            fprintf(stderr, "listener table full (%d)\n", IDS_MAX_LISTENERS);
            st->listeners_full_warned = 1;
        }
        return;
    }
    struct listener *l = &st->listeners[st->nlisteners++];
    memset(l, 0, sizeof(*l));
    l->used = 1;
    l->ip = ip;
    l->port = port;
    if (ids_in_learning(st, now)) {
        l->alerted = 1;
        return;
    }
    char ips[64];
    char msg[256];
    ip_to_str(ip, ips, sizeof(ips));
    snprintf(msg, sizeof(msg), "New service %s:%u answered a connection",
             ips, (unsigned)port);
    if (alert_emit(st, ALERT_NEW_LISTENER, ip, msg, now))
        l->alerted = 1;
}

static void note_dns(struct ids_state *st, uint32_t src, const uint8_t *payload,
                     size_t len, int is_tcp, time_t now) {
    const uint8_t *msg = payload;
    size_t mlen = len;
    if (!payload)
        return;
    if (is_tcp) {
        if (len < 14)
            return;
        unsigned ln = ((unsigned)payload[0] << 8) | payload[1];
        if (ln < 12 || (size_t)ln + 2 > len)
            return;
        msg = payload + 2;
        mlen = ln;
    }
    if (mlen < 12)
        return;
    if ((msg[2] >> 7) & 1)
        return;
    char qname[256];
    if (dns_first_question(msg, mlen, qname, sizeof(qname)) != 0 || !qname[0])
        return;
    st->stats.dns_queries++;
    db_log_dns(st, now, src, qname);
    char ips[64];
    char alert[320];
    ip_to_str(src, ips, sizeof(ips));
    snprintf(alert, sizeof(alert), "DNS query from %.63s for %.200s", ips, qname);
    alert_emit(st, ALERT_DNS_QUERY, src, alert, now);
    if (name_is_wpad(qname)) {
        snprintf(alert, sizeof(alert), "DNS query for wpad from %.63s", ips);
        alert_emit(st, ALERT_WPAD, src, alert, now);
    }
    if (badname_match(st, qname)) {
        snprintf(alert, sizeof(alert), "DNS query from %.63s for blocked name %.160s", ips, qname);
        alert_emit(st, ALERT_BAD_DNS, src, alert, now);
    }
}

static void note_cleartext(struct ids_state *st, uint32_t dst, uint16_t port, time_t now) {
    const char *proto = NULL;
    if (port == 21)
        proto = "ftp";
    else if (port == 23)
        proto = "telnet";
    else if (port == 80)
        proto = "http";
    if (!proto || !ip_is_host(dst))
        return;
    for (int i = 0; i < IDS_CLEAR_SLOTS; i++) {
        struct clear_slot *c = &st->clear_seen[i];
        if (c->used && c->ip == dst && c->port == port)
            return;
    }
    struct clear_slot *slot = NULL;
    for (int i = 0; i < IDS_CLEAR_SLOTS; i++) {
        if (!st->clear_seen[i].used) {
            slot = &st->clear_seen[i];
            break;
        }
    }
    if (!slot) {
        if (!st->clear_full_warned) {
            fprintf(stderr, "cleartext table full (%d)\n", IDS_CLEAR_SLOTS);
            st->clear_full_warned = 1;
        }
        return;
    }
    slot->used = 1;
    slot->ip = dst;
    slot->port = port;
    if (ids_in_learning(st, now))
        return;
    char ips[64];
    char msg[160];
    ip_to_str(dst, ips, sizeof(ips));
    snprintf(msg, sizeof(msg), "Cleartext %s to %s:%u", proto, ips, (unsigned)port);
    alert_emit(st, ALERT_CLEARTEXT, dst ^ port, msg, now);
}

void flow_handle(struct ids_state *st, const struct ip_view *ip, time_t now) {
    uint16_t sport = 0, dport = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t flags = 0;
    int is_tcp = ip->proto == 6;
    int is_udp = ip->proto == 17;

    if (is_udp) {
        struct udp_view udp;
        if (udp_parse(ip->l4, ip->l4_len, &udp) == 0) {
            sport = udp.sport;
            dport = udp.dport;
            payload = udp.payload;
            payload_len = udp.payload_len;
        }
    } else if (is_tcp) {
        struct tcp_view tcp;
        if (tcp_parse(ip->l4, ip->l4_len, &tcp) == 0) {
            sport = tcp.sport;
            dport = tcp.dport;
            payload = tcp.payload;
            payload_len = tcp.payload_len;
            flags = tcp.flags;
        }
    }

    struct flow_rec *f = flow_slot(st, ip->src, ip->dst, sport, dport, ip->proto, now);
    if (f) {
        unsigned add = ip->tot_len ? ip->tot_len : (unsigned)ip->l4_len;
        f->bytes += add;
        f->packets++;
        f->last_seen = now;
        f->dirty = 1;
    }
    st->stats.flow_packets++;

    if (is_tcp && ((flags & 0x10) || payload_len > 0))
        note_cleartext(st, ip->dst, dport, now);
    if (is_tcp && (flags & 0x12) == 0x02)
        note_syn(st, ip->src, ip->dst, dport, now);
    if (is_tcp && (flags & 0x12) == 0x12)
        note_listener(st, ip->src, sport, now);

    if ((is_udp || is_tcp) && (sport == 53 || dport == 53))
        note_dns(st, ip->src, payload, payload_len, is_tcp, now);

    if (is_tcp)
        traffic_analyze(st, ip, now);
}
