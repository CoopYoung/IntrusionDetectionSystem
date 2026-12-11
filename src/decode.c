#include "ids.h"

#include <stdio.h>
#include <string.h>

#ifndef DLT_EN10MB
#define DLT_EN10MB 1
#endif
#ifndef DLT_LINUX_SLL
#define DLT_LINUX_SLL 113
#endif
#ifndef DLT_LINUX_SLL2
#define DLT_LINUX_SLL2 276
#endif

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(((unsigned)p[0] << 8) | p[1]);
}

int frame_parse(int linktype, const uint8_t *frame, size_t caplen, struct frame_view *out) {
    size_t off = 0;
    uint16_t et = 0;
    memset(out, 0, sizeof(*out));
    if (!frame)
        return -1;
    if (linktype == DLT_EN10MB) {
        if (caplen < 14)
            return -1;
        memcpy(out->dst, frame, 6);
        memcpy(out->src, frame + 6, 6);
        out->have_src = 1;
        et = rd16(frame + 12);
        off = 14;
    } else if (linktype == DLT_LINUX_SLL) {
        if (caplen < 16)
            return -1;
        unsigned halen = rd16(frame + 4);
        if (halen >= 6) {
            memcpy(out->src, frame + 6, 6);
            out->have_src = 1;
        }
        et = rd16(frame + 14);
        off = 16;
    } else if (linktype == DLT_LINUX_SLL2) {
        if (caplen < 20)
            return -1;
        et = rd16(frame);
        if (frame[11] >= 6) {
            memcpy(out->src, frame + 12, 6);
            out->have_src = 1;
        }
        off = 20;
    } else {
        return -1;
    }
    if (et == 0x8100 && caplen >= off + 4) {
        et = rd16(frame + off + 2);
        off += 4;
    }
    if (off > caplen)
        return -1;
    out->ethertype = et;
    out->payload = frame + off;
    out->payload_len = caplen - off;
    return 0;
}

int ipv4_parse(const uint8_t *p, size_t len, struct ip_view *out) {
    unsigned ihl, frag, tot;
    memset(out, 0, sizeof(*out));
    if (!p || len < 20)
        return -1;
    if ((p[0] >> 4) != 4)
        return -1;
    ihl = (unsigned)(p[0] & 0x0f) * 4u;
    if (ihl < 20 || ihl > len)
        return -1;
    frag = rd16(p + 6);
    if ((frag & 0x1fff) != 0)
        return -1;
    tot = rd16(p + 2);
    if (tot < ihl)
        tot = (unsigned)len;
    if (tot > len)
        tot = (unsigned)len;
    memcpy(&out->src, p + 12, 4);
    memcpy(&out->dst, p + 16, 4);
    out->proto = p[9];
    out->l4 = p + ihl;
    out->l4_len = tot - ihl;
    out->tot_len = rd16(p + 2);
    return 0;
}

int udp_parse(const uint8_t *p, size_t len, struct udp_view *out) {
    unsigned ulen;
    memset(out, 0, sizeof(*out));
    if (!p || len < 8)
        return -1;
    out->sport = rd16(p);
    out->dport = rd16(p + 2);
    ulen = rd16(p + 4);
    out->payload = p + 8;
    out->payload_len = len - 8;
    if (ulen >= 8 && ulen <= len)
        out->payload_len = ulen - 8;
    return 0;
}

int tcp_parse(const uint8_t *p, size_t len, struct tcp_view *out) {
    unsigned off;
    memset(out, 0, sizeof(*out));
    if (!p || len < 20)
        return -1;
    out->sport = rd16(p);
    out->dport = rd16(p + 2);
    off = ((unsigned)p[12] >> 4) * 4u;
    if (off < 20 || off > len)
        return -1;
    out->flags = p[13];
    out->payload = p + off;
    out->payload_len = len - off;
    return 0;
}

void ids_on_frame(struct ids_state *st, int linktype,
                  const uint8_t *frame, size_t caplen,
                  time_t ts_sec, uint32_t ts_usec,
                  int do_broadcast, int do_flows) {
    struct frame_view fv;
    struct ip_view ip;
    if (!st || !frame || caplen == 0)
        return;
    st->stats.packets++;
    ring_push(st, frame, caplen, ts_sec, ts_usec);
    if (frame_parse(linktype, frame, caplen, &fv) != 0)
        return;

    if (fv.ethertype == 0x86dd) {
        if (do_broadcast)
            ra_handle(st, &fv, ts_sec);
        return;
    }
    if (fv.ethertype == 0x0806) {
        if (!do_broadcast)
            return;
        st->stats.arp_packets++;
        arp_handle(st, &fv, ts_sec);
        return;
    }
    if (fv.ethertype != 0x0800)
        return;
    if (ipv4_parse(fv.payload, fv.payload_len, &ip) != 0)
        return;

    if (do_broadcast && ip.proto == 17) {
        struct udp_view udp;
        if (udp_parse(ip.l4, ip.l4_len, &udp) == 0) {
            int dhcp = udp.dport == 67 || udp.dport == 68 || udp.sport == 67 || udp.sport == 68;
            int mdns = udp.dport == 5353 || udp.sport == 5353;
            int ssdp = udp.dport == 1900 || udp.sport == 1900;
            int llmnr = udp.dport == 5355 || udp.sport == 5355;
            int nbns = udp.dport == 137 || udp.sport == 137;
            if (dhcp) {
                st->stats.dhcp_packets++;
                dhcp_handle(st, fv.have_src ? fv.src : NULL, &ip, &udp, ts_sec);
            } else if (mdns) {
                st->stats.mdns_packets++;
                mdns_handle(st, fv.have_src ? fv.src : NULL, ip.src,
                            udp.payload, udp.payload_len, ts_sec);
            } else if (ssdp) {
                ssdp_handle(st, fv.have_src ? fv.src : NULL, ip.src,
                            udp.payload, udp.payload_len, ts_sec);
            } else if (llmnr) {
                names_handle(st, fv.have_src ? fv.src : NULL, ip.src,
                             udp.payload, udp.payload_len, ts_sec, 0);
            } else if (nbns) {
                names_handle(st, fv.have_src ? fv.src : NULL, ip.src,
                             udp.payload, udp.payload_len, ts_sec, 1);
            }
        }
    }
    if (do_flows)
        flow_handle(st, &ip, ts_sec);
}

pcap_t *capture_open(const char *iface, const char *filter, int *linktype, char *err, size_t err_len) {
    char ebuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    pcap_t *handle;
    if (err && err_len)
        err[0] = '\0';
    handle = pcap_open_live(iface, IDS_SNAPLEN, 1, 1000, ebuf);
    if (!handle) {
        if (err && err_len)
            snprintf(err, err_len, "%s", ebuf);
        return NULL;
    }
    if (pcap_compile(handle, &fp, filter, 1, PCAP_NETMASK_UNKNOWN) == -1 ||
        pcap_setfilter(handle, &fp) == -1) {
        if (err && err_len)
            snprintf(err, err_len, "%s", pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }
    pcap_freecode(&fp);
    if (pcap_setnonblock(handle, 1, ebuf) == -1) {
        if (err && err_len)
            snprintf(err, err_len, "%s", ebuf);
        pcap_close(handle);
        return NULL;
    }
    if (linktype)
        *linktype = pcap_datalink(handle);
    return handle;
}
