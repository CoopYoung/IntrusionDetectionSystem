#include "ids.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_failed;
static int g_passed;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
    } else { \
        g_passed++; \
    } \
} while (0)

static struct ids_state *fresh(void) {
    struct ids_state *st = ids_state_new();
    if (!st)
        return NULL;
    snprintf(st->dbpath, sizeof(st->dbpath), ":memory:");
    st->learn_sec = 0;
    st->ring_on = 0;
    st->http_port = 0;
    st->stats.start = time(NULL);
    if (db_open(st) != 0) {
        ids_state_free(st);
        return NULL;
    }
    return st;
}

static size_t eth_hdr(uint8_t *b, const char *dst, const char *src, unsigned et) {
    uint8_t d[6], s[6];
    parse_mac(dst, d);
    parse_mac(src, s);
    memcpy(b, d, 6);
    memcpy(b + 6, s, 6);
    b[12] = (uint8_t)(et >> 8);
    b[13] = (uint8_t)(et & 0xff);
    return 14;
}

static size_t build_arp(uint8_t *b, int op, const char *eth_src,
                        const char *sha, const char *spa,
                        const char *tha, const char *tpa) {
    size_t n = eth_hdr(b, "ff:ff:ff:ff:ff:ff", eth_src, 0x0806);
    uint8_t *a = b + n;
    uint32_t ip;
    memset(a, 0, 28);
    a[1] = 1;
    a[2] = 0x08;
    a[4] = 6;
    a[5] = 4;
    a[7] = (uint8_t)op;
    parse_mac(sha, a + 8);
    parse_ip(spa, &ip);
    memcpy(a + 14, &ip, 4);
    parse_mac(tha, a + 18);
    parse_ip(tpa, &ip);
    memcpy(a + 24, &ip, 4);
    return n + 28;
}

static size_t build_l4(uint8_t *b, int proto,
                       const char *srcmac, const char *dstmac,
                       const char *srcip, const char *dstip,
                       uint16_t sport, uint16_t dport, uint8_t tcp_flags,
                       const uint8_t *payload, size_t plen) {
    size_t n = eth_hdr(b, dstmac, srcmac, 0x0800);
    uint8_t *ip = b + n;
    uint8_t *l4 = ip + 20;
    uint32_t s, d;
    unsigned l4len = (proto == 6 ? 20u : 8u) + (unsigned)plen;
    unsigned tot = 20u + l4len;
    memset(ip, 0, tot);
    ip[0] = 0x45;
    ip[2] = (uint8_t)(tot >> 8);
    ip[3] = (uint8_t)(tot & 0xff);
    ip[8] = 64;
    ip[9] = (uint8_t)proto;
    parse_ip(srcip, &s);
    parse_ip(dstip, &d);
    memcpy(ip + 12, &s, 4);
    memcpy(ip + 16, &d, 4);
    l4[0] = (uint8_t)(sport >> 8);
    l4[1] = (uint8_t)(sport & 0xff);
    l4[2] = (uint8_t)(dport >> 8);
    l4[3] = (uint8_t)(dport & 0xff);
    if (proto == 17) {
        l4[4] = (uint8_t)(l4len >> 8);
        l4[5] = (uint8_t)(l4len & 0xff);
        if (payload && plen)
            memcpy(l4 + 8, payload, plen);
    } else {
        l4[12] = 0x50;
        l4[13] = tcp_flags;
        if (payload && plen)
            memcpy(l4 + 20, payload, plen);
    }
    return n + tot;
}

static size_t build_dhcp(uint8_t *out, uint8_t type, const char *chaddr,
                         const char *yiaddr, const char *reqip,
                         const char *serverid, const char *host) {
    size_t i = 240;
    uint32_t ip;
    memset(out, 0, 512);
    out[0] = (type == 2 || type == 5) ? 2 : 1;
    out[1] = 1;
    out[2] = 6;
    if (yiaddr && yiaddr[0]) {
        parse_ip(yiaddr, &ip);
        memcpy(out + 16, &ip, 4);
    }
    parse_mac(chaddr, out + 28);
    out[236] = 0x63;
    out[237] = 0x82;
    out[238] = 0x53;
    out[239] = 0x63;
    out[i++] = 53;
    out[i++] = 1;
    out[i++] = type;
    if (host && host[0]) {
        size_t n = strlen(host);
        out[i++] = 12;
        out[i++] = (uint8_t)n;
        memcpy(out + i, host, n);
        i += n;
    }
    if (reqip && reqip[0]) {
        parse_ip(reqip, &ip);
        out[i++] = 50;
        out[i++] = 4;
        memcpy(out + i, &ip, 4);
        i += 4;
    }
    if (serverid && serverid[0]) {
        parse_ip(serverid, &ip);
        out[i++] = 54;
        out[i++] = 4;
        memcpy(out + i, &ip, 4);
        i += 4;
    }
    out[i++] = 255;
    return i;
}

static void feed(struct ids_state *st, const uint8_t *frame, size_t len, time_t ts,
                 int bcast, int flows) {
    ids_on_frame(st, DLT_EN10MB, frame, len, ts, 0, bcast, flows);
}

static int count_prefix(const char *dir, const char *prefix) {
    DIR *d = opendir(dir);
    struct dirent *de;
    int n = 0;
    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, prefix, strlen(prefix)) == 0)
            n++;
    }
    closedir(d);
    return n;
}

static void test_oui_and_names(void) {
    uint8_t mac[6];
    char vendor[32];
    uint8_t msg[64];
    char name[128];
    size_t next = 0;
    CHECK(oui_table_is_sorted());
    parse_mac("b8:27:eb:01:02:03", mac);
    oui_lookup(mac, vendor, sizeof(vendor));
    CHECK(strcmp(vendor, "Raspberry Pi") == 0);
    parse_mac("52:54:00:11:22:33", mac);
    oui_lookup(mac, vendor, sizeof(vendor));
    CHECK(strcmp(vendor, "QEMU") == 0);
    parse_mac("02:11:22:33:44:55", mac);
    oui_lookup(mac, vendor, sizeof(vendor));
    CHECK(strcmp(vendor, "Locally administered") == 0);
    parse_mac("00:00:01:02:03:04", mac);
    oui_lookup(mac, vendor, sizeof(vendor));
    CHECK(vendor[0] == '\0');

    memset(msg, 0, sizeof(msg));
    msg[5] = 1;
    size_t i = 12;
    msg[i++] = 3;
    memcpy(msg + i, "www", 3);
    i += 3;
    msg[i++] = 7;
    memcpy(msg + i, "example", 7);
    i += 7;
    msg[i++] = 3;
    memcpy(msg + i, "com", 3);
    i += 3;
    msg[i++] = 0;
    CHECK(dns_first_question(msg, i, name, sizeof(name)) == 0);
    CHECK(strcmp(name, "www.example.com") == 0);

    size_t comp = i;
    msg[comp++] = 3;
    memcpy(msg + comp, "www", 3);
    comp += 3;
    msg[comp++] = 0xc0;
    msg[comp++] = 16; /* example.com, after the www label */
    CHECK(dns_read_name(msg, comp, i, name, sizeof(name), &next) == 0);
    CHECK(strcmp(name, "www.example.com") == 0);

    msg[12] = 0xc0;
    msg[13] = 12;
    CHECK(dns_read_name(msg, 14, 12, name, sizeof(name), &next) != 0);
}

static void test_learning_and_conflict(void) {
    struct ids_state *st = fresh();
    uint8_t frame[128];
    time_t now = time(NULL);
    size_t n;
    struct device *d;
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;
    n = build_arp(frame, 2, "aa:aa:aa:aa:aa:01",
                  "aa:aa:aa:aa:aa:01", "10.2.0.2",
                  "00:00:00:00:00:00", "10.2.0.2");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NEW_DEVICE] == 0);
    CHECK(st->stats.alerts[ALERT_MAC_CONFLICT] == 0);
    CHECK(st->stats.alerts[ALERT_GRAT_ARP] == 0);
    n = build_arp(frame, 2, "aa:aa:aa:aa:aa:02",
                  "aa:aa:aa:aa:aa:02", "10.2.0.2",
                  "00:00:00:00:00:00", "10.2.0.2");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_MAC_CONFLICT] == 1);
    CHECK(st->stats.alerts[ALERT_GRAT_ARP] == 1);
    CHECK(st->stats.alerts[ALERT_NEW_DEVICE] == 0);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_MAC_CONFLICT] == 1);
    d = inventory_find(st, 0);
    {
        uint32_t ip;
        parse_ip("10.2.0.2", &ip);
        d = inventory_find(st, ip);
    }
    CHECK(d != NULL);
    CHECK(d->have_trusted);
    CHECK(d->trusted_mac[5] == 0x01);
    CHECK(d->mac[5] == 0x02);
    ids_state_free(st);
}

static void test_new_device_and_gateway(void) {
    struct ids_state *st = fresh();
    uint8_t frame[128];
    time_t now = time(NULL);
    size_t n;
    uint32_t ip;
    struct device *d;
    CHECK(st != NULL);
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:10",
                  "aa:aa:aa:aa:aa:10", "10.3.0.8",
                  "00:00:00:00:00:00", "10.3.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NEW_DEVICE] == 1);
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:10",
                  "aa:aa:aa:aa:aa:10", "10.3.0.8",
                  "00:00:00:00:00:00", "10.3.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NEW_DEVICE] == 1);

    parse_ip("10.4.0.1", &st->gateway_ip);
    parse_mac("11:11:11:11:11:11", st->gateway_mac);
    st->have_gateway_mac = 1;
    n = build_arp(frame, 2, "22:22:22:22:22:22",
                  "22:22:22:22:22:22", "10.4.0.1",
                  "00:00:00:00:00:00", "10.4.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_GATEWAY_CLAIM] == 1);
    CHECK(st->stats.alerts[ALERT_MAC_CONFLICT] == 0);
    parse_ip("10.4.0.1", &ip);
    d = inventory_find(st, ip);
    CHECK(d != NULL);
    CHECK(mac_equal(d->trusted_mac, st->gateway_mac));
    ids_state_free(st);
}

static void test_unsolicited(void) {
    struct ids_state *st = fresh();
    uint8_t frame[128];
    time_t now = time(NULL);
    size_t n;
    CHECK(st != NULL);
    n = build_arp(frame, 2, "aa:aa:aa:aa:aa:20",
                  "aa:aa:aa:aa:aa:20", "10.5.0.5",
                  "aa:aa:aa:aa:aa:01", "10.5.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_UNSOLICITED_REPLY] == 1);

    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:01",
                  "aa:aa:aa:aa:aa:01", "10.5.0.1",
                  "00:00:00:00:00:00", "10.5.0.6");
    feed(st, frame, n, now, 1, 0);
    n = build_arp(frame, 2, "aa:aa:aa:aa:aa:21",
                  "aa:aa:aa:aa:aa:21", "10.5.0.6",
                  "aa:aa:aa:aa:aa:01", "10.5.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_UNSOLICITED_REPLY] == 1);
    ids_state_free(st);
}

static void test_persist(void) {
    char path[128];
    struct ids_state *st;
    uint8_t frame[128];
    time_t now = time(NULL);
    uint32_t ip;
    struct device *d;
    size_t n;
    snprintf(path, sizeof(path), "/tmp/ids-test-%d.db", (int)getpid());
    unlink(path);
    st = ids_state_new();
    CHECK(st != NULL);
    snprintf(st->dbpath, sizeof(st->dbpath), "%s", path);
    st->learn_sec = 3600;
    st->ring_on = 0;
    st->stats.start = now;
    CHECK(db_open(st) == 0);
    n = build_arp(frame, 1, "b8:27:eb:00:00:01",
                  "b8:27:eb:00:00:01", "10.6.0.4",
                  "00:00:00:00:00:00", "10.6.0.1");
    feed(st, frame, n, now, 1, 0);
    ids_state_free(st);

    st = ids_state_new();
    snprintf(st->dbpath, sizeof(st->dbpath), "%s", path);
    st->ring_on = 0;
    CHECK(db_open(st) == 0);
    CHECK(db_load_devices(st) == 0);
    CHECK(st->had_baseline == 1);
    parse_ip("10.6.0.4", &ip);
    d = inventory_find(st, ip);
    CHECK(d != NULL);
    CHECK(d->have_trusted);
    CHECK(d->trusted_mac[0] == 0xb8);
    CHECK(strcmp(d->vendor, "Raspberry Pi") == 0);
    st->learn_sec = 3600;
    st->stats.start = now;
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:99",
                  "aa:aa:aa:aa:aa:99", "10.6.0.9",
                  "00:00:00:00:00:00", "10.6.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NEW_DEVICE] == 1);
    ids_state_free(st);
    unlink(path);
}

static void test_dhcp_mdns_sweep(void) {
    struct ids_state *st = fresh();
    uint8_t dhcp[512], frame[1600];
    time_t now = time(NULL);
    size_t dn, n;
    uint32_t ip;
    struct device *d;
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;

    dn = build_dhcp(dhcp, 2, "10:20:30:40:50:60", "10.7.0.20", NULL, "10.7.0.1", NULL);
    n = build_l4(frame, 17, "aa:bb:cc:dd:ee:01", "ff:ff:ff:ff:ff:ff",
                 "10.7.0.1", "255.255.255.255", 67, 68, 0, dhcp, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_ROGUE_DHCP] == 0);
    dn = build_dhcp(dhcp, 2, "10:20:30:40:50:61", "10.7.0.21", NULL, "10.7.0.2", NULL);
    n = build_l4(frame, 17, "aa:bb:cc:dd:ee:02", "ff:ff:ff:ff:ff:ff",
                 "10.7.0.2", "255.255.255.255", 67, 68, 0, dhcp, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_ROGUE_DHCP] == 1);

    dn = build_dhcp(dhcp, 3, "b8:27:eb:10:10:10", NULL, "10.7.1.5", NULL, "pi-hole");
    n = build_l4(frame, 17, "b8:27:eb:10:10:10", "ff:ff:ff:ff:ff:ff",
                 "0.0.0.0", "255.255.255.255", 68, 67, 0, dhcp, dn);
    feed(st, frame, n, now, 1, 0);
    parse_ip("10.7.1.5", &ip);
    d = inventory_find(st, ip);
    CHECK(d != NULL);
    CHECK(strcmp(d->hostname, "pi-hole") == 0);

    st->stats.alerts[ALERT_ROGUE_DHCP] = 0;
    st->ndhcp_servers = 0;
    memset(st->dhcp_servers, 0, sizeof(st->dhcp_servers));
    parse_mac("de:ad:be:ef:00:01", st->gateway_mac);
    st->have_gateway_mac = 1;
    dn = build_dhcp(dhcp, 5, "10:20:30:40:50:70", "10.7.2.8", NULL, "10.7.2.1", NULL);
    n = build_l4(frame, 17, "11:22:33:44:55:66", "ff:ff:ff:ff:ff:ff",
                 "10.7.2.1", "255.255.255.255", 67, 68, 0, dhcp, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_ROGUE_DHCP] == 1);

    for (int i = 0; i < IDS_ARP_SWEEP_MIN; i++) {
        char target[32];
        snprintf(target, sizeof(target), "10.8.0.%d", i + 1);
        n = build_arp(frame, 1, "ab:ab:ab:ab:ab:ab",
                      "ab:ab:ab:ab:ab:ab", "10.8.0.9",
                      "00:00:00:00:00:00", target);
        feed(st, frame, n, now, 1, 0);
    }
    CHECK(st->stats.alerts[ALERT_ARP_SWEEP] == 1);

    for (int i = 0; i < IDS_DHCP_SWEEP_MIN; i++) {
        dn = build_dhcp(dhcp, 1, "cd:cd:cd:cd:cd:cd", NULL, NULL, NULL, NULL);
        n = build_l4(frame, 17, "cd:cd:cd:cd:cd:cd", "ff:ff:ff:ff:ff:ff",
                     "0.0.0.0", "255.255.255.255", 68, 67, 0, dhcp, dn);
        feed(st, frame, n, now, 1, 0);
    }
    CHECK(st->stats.alerts[ALERT_DHCP_SWEEP] == 1);

    {
        uint8_t dns[64];
        size_t di = 0;
        memset(dns, 0, sizeof(dns));
        dns[2] = 0x80;
        dns[7] = 1;
        di = 12;
        dns[di++] = 5;
        memcpy(dns + di, "phone", 5);
        di += 5;
        dns[di++] = 5;
        memcpy(dns + di, "local", 5);
        di += 5;
        dns[di++] = 0;
        dns[di++] = 0;
        dns[di++] = 1;
        dns[di++] = 0;
        dns[di++] = 1;
        dns[di++] = 0;
        dns[di++] = 0;
        dns[di++] = 0;
        dns[di++] = 60;
        dns[di++] = 0;
        dns[di++] = 4;
        dns[di++] = 10;
        dns[di++] = 9;
        dns[di++] = 9;
        dns[di++] = 9;
        n = build_l4(frame, 17, "02:00:00:00:00:09", "01:00:5e:00:00:fb",
                     "10.9.9.9", "224.0.0.251", 5353, 5353, 0, dns, di);
        feed(st, frame, n, now, 1, 0);
        parse_ip("10.9.9.9", &ip);
        d = inventory_find(st, ip);
        CHECK(d != NULL);
        CHECK(strcmp(d->hostname, "phone.local") == 0);
        CHECK(strcmp(d->vendor, "Locally administered") == 0);
    }
    ids_state_free(st);
}

static void test_flows_and_dns(void) {
    struct ids_state *st = fresh();
    uint8_t frame[256];
    uint8_t query[64];
    time_t now = time(NULL);
    size_t n, qn;
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;
    for (int port = 1; port <= IDS_SYN_PORT_MIN; port++) {
        n = build_l4(frame, 6, "02:00:00:00:00:01", "02:00:00:00:00:02",
                     "10.10.0.8", "10.10.0.1", 40000, (uint16_t)port, 0x02, NULL, 0);
        feed(st, frame, n, now, 0, 1);
    }
    CHECK(st->stats.alerts[ALERT_SYN_SCAN] == 1);
    CHECK(st->stats.flow_packets >= (uint64_t)IDS_SYN_PORT_MIN);

    n = build_l4(frame, 6, "02:00:00:00:00:02", "02:00:00:00:00:01",
                 "10.10.0.1", "10.10.0.8", 443, 40000, 0x12, NULL, 0);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_NEW_LISTENER] == 0);
    st->learn_sec = 0;
    n = build_l4(frame, 6, "02:00:00:00:00:02", "02:00:00:00:00:01",
                 "10.10.0.1", "10.10.0.8", 80, 40001, 0x12, NULL, 0);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_NEW_LISTENER] == 1);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_NEW_LISTENER] == 1);

    memset(query, 0, sizeof(query));
    query[5] = 1;
    qn = 12;
    query[qn++] = 7;
    memcpy(query + qn, "example", 7);
    qn += 7;
    query[qn++] = 3;
    memcpy(query + qn, "com", 3);
    qn += 3;
    query[qn++] = 0;
    query[qn++] = 0;
    query[qn++] = 1;
    query[qn++] = 0;
    query[qn++] = 1;
    n = build_l4(frame, 17, "02:00:00:00:00:01", "02:00:00:00:00:02",
                 "10.10.0.8", "10.10.0.1", 53000, 53, 0, query, qn);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.dns_queries == 1);
    CHECK(st->stats.alerts[ALERT_DNS_QUERY] == 1);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM dns_queries") == 1);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.dns_queries == 2);
    CHECK(st->stats.alerts[ALERT_DNS_QUERY] == 1);

    db_flush_flows(st);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM flows") > 0);
    ids_state_free(st);
}

static void test_purge_http_ring(void) {
    struct ids_state *st = fresh();
    struct buf resp;
    uint8_t frame[128];
    time_t now = time(NULL);
    char dir[64];
    FILE *f;
    uint32_t quoted_ip = 0;
    size_t n;
    int files;
    CHECK(st != NULL);
    db_log_packet(st, now - 100000, "REQ", "10.0.0.1", "aa:aa:aa:aa:aa:01", "10.0.0.2", "00:00:00:00:00:00");
    db_log_packet(st, now, "REQ", "10.0.0.3", "aa:aa:aa:aa:aa:02", "10.0.0.4", "00:00:00:00:00:00");
    alert_emit(st, ALERT_NEW_DEVICE, 1, "keep me", now);
    st->last_purge = 0;
    db_maintenance(st, now);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM packets") == 1);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM alerts") == 1);

    st->packet_max_rows = 2;
    st->last_purge = 0;
    db_log_packet(st, now, "REQ", "10.0.0.5", "aa:aa:aa:aa:aa:03", "10.0.0.6", "00:00:00:00:00:00");
    db_log_packet(st, now, "REQ", "10.0.0.7", "aa:aa:aa:aa:aa:04", "10.0.0.8", "00:00:00:00:00:00");
    db_maintenance(st, now);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM packets") <= 2);

    parse_ip("10.1.2.3", &quoted_ip);
    inventory_observe(st, quoted_ip, NULL, "a\"b", now, NULL, NULL);
    CHECK(buf_init(&resp, 1024) == 0);
    CHECK(http_process(st, "GET /api/devices HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "10.1.2.3") != NULL);
    CHECK(strstr(resp.data, "a\\\"b") != NULL);
    buf_clear(&resp);
    CHECK(http_process(st, "GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "\"ok\":true") != NULL);
    buf_clear(&resp);
    CHECK(http_process(st, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "ids_up 1") != NULL);
    CHECK(strstr(resp.data, "ids_alerts_total{type=\"NEW_DEVICE\"}") != NULL);
    snprintf(st->token, sizeof(st->token), "s3cret");
    buf_clear(&resp);
    CHECK(http_process(st, "GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "401") != NULL);
    buf_clear(&resp);
    CHECK(http_process(st,
                       "GET /api/health HTTP/1.1\r\nHost: x\r\nX-Ids-Token: s3cret\r\n\r\n",
                       &resp) == 0);
    CHECK(strstr(resp.data, "200") != NULL);
    buf_clear(&resp);
    CHECK(http_process(st,
                       "GET /metrics HTTP/1.1\r\nAuthorization: Bearer s3cret\r\n\r\n",
                       &resp) == 0);
    CHECK(strstr(resp.data, "ids_up 1") != NULL);
    st->token[0] = '\0';
    snprintf(st->dashboard_dir, sizeof(st->dashboard_dir), "dashboard");
    buf_clear(&resp);
    CHECK(http_process(st, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "Network health") != NULL);
    buf_clear(&resp);
    CHECK(http_process(st, "GET /app.js HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "fetch") != NULL);
    buf_clear(&resp);
    CHECK(http_process(st, "GET /../Makefile HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
    CHECK(strstr(resp.data, "404") != NULL);
    buf_free(&resp);

    snprintf(dir, sizeof(dir), "/tmp/ids-ring-%d", (int)getpid());
    mkdir(dir, 0755);
    snprintf(st->ring_dir, sizeof(st->ring_dir), "%s", dir);
    st->ring_on = 1;
    st->ring_max_files = 2;
    CHECK(ring_init(st) == 0);
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:01",
                  "aa:aa:aa:aa:aa:01", "10.20.0.1",
                  "00:00:00:00:00:00", "10.20.0.2");
    feed(st, frame, n, now, 1, 0);
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:02",
                  "aa:aa:aa:aa:aa:02", "10.20.0.3",
                  "00:00:00:00:00:00", "10.20.0.2");
    feed(st, frame, n, now, 1, 0);
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:03",
                  "aa:aa:aa:aa:aa:03", "10.20.0.4",
                  "00:00:00:00:00:00", "10.20.0.2");
    feed(st, frame, n, now, 1, 0);
    files = count_prefix(dir, "alert-");
    CHECK(files == 2);
    {
        DIR *d = opendir(dir);
        struct dirent *de;
        int saw_magic = 0;
        while (d && (de = readdir(d)) != NULL) {
            char path[512];
            unsigned char magic[4];
            if (strncmp(de->d_name, "alert-", 6) != 0)
                continue;
            snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
            f = fopen(path, "rb");
            if (!f)
                continue;
            if (fread(magic, 1, 4, f) == 4 &&
                magic[0] == 0xd4 && magic[1] == 0xc3 && magic[2] == 0xb2 && magic[3] == 0xa1)
                saw_magic = 1;
            fclose(f);
            unlink(path);
        }
        if (d)
            closedir(d);
        CHECK(saw_magic == 1);
    }
    rmdir(dir);
    ids_state_free(st);
}

static void test_cli_devices(void) {
    char path[256], outpath[256];
    char *argv[] = {"idsd", "-d", path, NULL};
    struct ids_state *st;
    uint8_t mac[6] = {0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x01};
    uint32_t ip;
    int saved, fd, rc;
    FILE *f;
    char buf[1024];
    time_t now = time(NULL);
    snprintf(path, sizeof(path), "/tmp/ids-cli-%d.db", (int)getpid());
    snprintf(outpath, sizeof(outpath), "/tmp/ids-cli-%d.txt", (int)getpid());
    unlink(path);
    st = ids_state_new();
    snprintf(st->dbpath, sizeof(st->dbpath), "%s", path);
    st->ring_on = 0;
    CHECK(db_open(st) == 0);
    parse_ip("10.30.0.7", &ip);
    inventory_observe(st, ip, mac, "sensor", now, NULL, NULL);
    ids_state_free(st);

    saved = dup(STDOUT_FILENO);
    fd = open(outpath, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    CHECK(saved >= 0 && fd >= 0);
    dup2(fd, STDOUT_FILENO);
    close(fd);
    rc = cmd_devices(3, argv);
    fflush(stdout);
    dup2(saved, STDOUT_FILENO);
    close(saved);
    CHECK(rc == 0);
    f = fopen(outpath, "r");
    CHECK(f != NULL);
    memset(buf, 0, sizeof(buf));
    if (f)
        fread(buf, 1, sizeof(buf) - 1, f);
    if (f)
        fclose(f);
    CHECK(strstr(buf, "10.30.0.7") != NULL);
    CHECK(strstr(buf, "sensor") != NULL);
    CHECK(strstr(buf, "online") != NULL);
    unlink(path);
    unlink(outpath);
}

static void test_sll_and_mismatch(void) {
    struct ids_state *st = fresh();
    uint8_t frame[128];
    time_t now = time(NULL);
    size_t n;
    CHECK(st != NULL);
    n = build_arp(frame, 1, "aa:aa:aa:aa:aa:01",
                  "bb:bb:bb:bb:bb:02", "10.40.0.2",
                  "00:00:00:00:00:00", "10.40.0.1");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_MAC_CONFLICT] >= 1);

    memset(frame, 0, sizeof(frame));
    frame[4] = 0;
    frame[5] = 6;
    parse_mac("aa:aa:aa:aa:aa:05", frame + 6);
    frame[14] = 0x08;
    frame[15] = 0x06;
    {
        uint8_t *a = frame + 16;
        uint32_t ip;
        a[1] = 1;
        a[2] = 0x08;
        a[4] = 6;
        a[5] = 4;
        a[7] = 1;
        parse_mac("aa:aa:aa:aa:aa:05", a + 8);
        parse_ip("10.40.1.5", &ip);
        memcpy(a + 14, &ip, 4);
        parse_ip("10.40.1.1", &ip);
        memcpy(a + 24, &ip, 4);
    }
    ids_on_frame(st, DLT_LINUX_SLL, frame, 16 + 28, now, 0, 1, 0);
    CHECK(st->stats.arp_packets >= 2);
    {
        uint32_t ip;
        parse_ip("10.40.1.5", &ip);
        CHECK(inventory_find(st, ip) != NULL);
    }
    ids_state_free(st);
}

static void test_traffic_analysis(void) {
    struct ids_state *st = fresh();
    uint8_t frame[1600];
    uint8_t body[1360];
    time_t now = time(NULL);
    size_t n;
    CHECK(st != NULL);
    memset(body, 0, sizeof(body));

    for (int i = 0; i < 10; i++) {
        n = build_l4(frame, 6, "02:00:00:00:00:09", "02:00:00:00:00:0a",
                     "10.50.0.9", "10.50.0.10", 41000, 80, 0x02, NULL, 0);
        feed(st, frame, n, now, 0, 1);
    }
    CHECK(st->stats.alerts[ALERT_SYN_FLOOD] == 0);
    CHECK(st->stats.alerts[ALERT_PORT_SCAN] == 0);

    for (int i = 10; i < 51; i++) {
        n = build_l4(frame, 6, "02:00:00:00:00:09", "02:00:00:00:00:0a",
                     "10.50.0.9", "10.50.0.10", 41000, 80, 0x02, NULL, 0);
        feed(st, frame, n, now, 0, 1);
    }
    CHECK(st->stats.alerts[ALERT_PORT_SCAN] == 1);
    CHECK(st->stats.alerts[ALERT_SYN_FLOOD] == 0);
    CHECK(db_scalar(st,
                    "SELECT COUNT(*) FROM alerts WHERE type='PORT_SCAN' "
                    "AND message LIKE '%confidence%' AND message LIKE '%window%'") == 1);

    for (int i = 51; i < 101; i++) {
        n = build_l4(frame, 6, "02:00:00:00:00:09", "02:00:00:00:00:0a",
                     "10.50.0.9", "10.50.0.10", 41000, 80, 0x02, NULL, 0);
        feed(st, frame, n, now, 0, 1);
    }
    CHECK(st->stats.alerts[ALERT_SYN_FLOOD] == 1);
    CHECK(st->stats.alerts[ALERT_PORT_SCAN] == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    for (int i = 0; i < IDS_TA_MIN_SAMPLES; i++) {
        n = build_l4(frame, 6, "02:00:00:00:00:0b", "02:00:00:00:00:0c",
                     "10.50.0.11", "10.50.0.12", 42000, 443, 0x10, body, 160);
        feed(st, frame, n, now + i, 0, 1);
    }
    CHECK(st->stats.alerts[ALERT_ANOMALY] == 0);
    CHECK(st->stats.alerts[ALERT_SYN_FLOOD] == 0);
    CHECK(st->stats.alerts[ALERT_PORT_SCAN] == 0);

    n = build_l4(frame, 6, "02:00:00:00:00:0b", "02:00:00:00:00:0c",
                 "10.50.0.11", "10.50.0.12", 42000, 443, 0x10, body, 1360);
    feed(st, frame, n, now + IDS_TA_MIN_SAMPLES, 0, 1);
    CHECK(st->stats.alerts[ALERT_ANOMALY] == 1);
    CHECK(st->stats.alerts[ALERT_SYN_FLOOD] == 0);
    CHECK(st->stats.alerts[ALERT_PORT_SCAN] == 0);
    CHECK(db_scalar(st,
                    "SELECT COUNT(*) FROM alerts WHERE type='ANOMALY' "
                    "AND message LIKE '%confidence%' AND message LIKE '%window%'") == 1);
    ids_state_free(st);
}

static size_t put_dns_name(uint8_t *p, const char *dotted) {
    size_t n = 0;
    const char *s = dotted;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t lab = dot ? (size_t)(dot - s) : strlen(s);
        p[n++] = (uint8_t)lab;
        memcpy(p + n, s, lab);
        n += lab;
        if (!dot)
            break;
        s = dot + 1;
    }
    p[n++] = 0;
    return n;
}

static void test_sensor(void) {
    struct ids_state *st = fresh();
    uint8_t frame[1200];
    uint8_t mac[6];
    time_t now = 1700000000;
    size_t n;
    uint32_t gw = 0, devip = 0;
    struct device *d;
    int found;
    CHECK(st != NULL);
    parse_ip("10.9.0.1", &gw);
    st->gateway_ip = gw;
    parse_mac("02:00:00:00:00:11", mac);
    memcpy(st->host_mac, mac, 6);
    st->have_host_mac = 1;
    CHECK(presence_build_probe(frame, sizeof(frame), mac, gw) == 42);
    CHECK(frame[12] == 0x08 && frame[13] == 0x06);
    CHECK(frame[21] == 1);
    presence_tick(st, now);
    presence_tick(st, now + IDS_ARP_PROBE_SEC);
    CHECK(st->stats.alerts[ALERT_GATEWAY_DOWN] == 0);
    presence_tick(st, now + 2 * IDS_ARP_PROBE_SEC);
    CHECK(st->stats.alerts[ALERT_GATEWAY_DOWN] == 1);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM events WHERE kind='gateway'") == 1);
    n = build_arp(frame, 2, "02:00:00:00:00:01",
                  "02:00:00:00:00:01", "10.9.0.1",
                  "00:00:00:00:00:00", "0.0.0.0");
    feed(st, frame, n, now + 61, 1, 0);
    CHECK(st->stats.alerts[ALERT_GATEWAY_UP] == 1);
    CHECK(st->gateway_down == 0);

    parse_ip("10.9.0.50", &devip);
    inventory_observe(st, devip, mac, "cam", now, NULL, NULL);
    d = inventory_find(st, devip);
    CHECK(d != NULL);
    CHECK(inventory_set_watched(st, devip, 1) == 0);
    d->seen_this_run = 0;
    d->last_seen = now - 5000;
    presence_tick(st, now);
    CHECK(st->stats.alerts[ALERT_DEVICE_OFFLINE] == 0);
    d->seen_this_run = 1;
    presence_tick(st, now);
    CHECK(st->stats.alerts[ALERT_DEVICE_OFFLINE] == 1);
    inventory_observe(st, devip, mac, "cam", now, NULL, NULL);
    CHECK(st->stats.alerts[ALERT_DEVICE_ONLINE] == 1);

    st->learn_sec = 3600;
    st->stats.start = now;
    st->had_baseline = 0;
    d->offline_alerted = 0;
    d->last_seen = now - 5000;
    d->seen_this_run = 1;
    presence_tick(st, now);
    CHECK(st->stats.alerts[ALERT_DEVICE_OFFLINE] == 1);

    inventory_observe(st, devip, mac, "camera", now, NULL, NULL);
    CHECK(db_scalar(st, "SELECT COUNT(*) FROM events WHERE kind='hostname'") == 1);
    st->ndevices = 0;
    memset(st->devices, 0, sizeof(st->devices));
    CHECK(db_load_devices(st) == 0);
    d = inventory_find(st, devip);
    CHECK(d != NULL && d->watched == 1 && d->seen_this_run == 0);

    {
        uint8_t dns[256];
        size_t o = 12;
        size_t rdlen_at, rstart;
        memset(dns, 0, sizeof(dns));
        dns[7] = 2;
        o += put_dns_name(dns + o, "_http._tcp.local");
        dns[o++] = 0;
        dns[o++] = 12;
        dns[o++] = 0;
        dns[o++] = 1;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 120;
        rdlen_at = o;
        o += 2;
        rstart = o;
        o += put_dns_name(dns + o, "Living._http._tcp.local");
        dns[rdlen_at] = (uint8_t)((o - rstart) >> 8);
        dns[rdlen_at + 1] = (uint8_t)((o - rstart) & 0xff);
        o += put_dns_name(dns + o, "Living._http._tcp.local");
        dns[o++] = 0;
        dns[o++] = 33;
        dns[o++] = 0;
        dns[o++] = 1;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 120;
        dns[o++] = 0;
        dns[o++] = 7;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 0;
        dns[o++] = 0x1f;
        dns[o++] = 0x90;
        dns[o++] = 0;
        n = build_l4(frame, 17, "02:00:00:00:00:21", "01:00:5e:00:00:fb",
                     "10.9.0.60", "224.0.0.251", 5353, 5353, 0, dns, o);
        feed(st, frame, n, now, 1, 0);
        found = 0;
        for (int i = 0; i < IDS_MAX_SERVICES; i++) {
            if (st->services[i].used && strcmp(st->services[i].name, "Living") == 0 &&
                strcmp(st->services[i].stype, "_http._tcp") == 0 &&
                st->services[i].port == 8080)
                found = 1;
        }
        CHECK(found == 1);
        parse_ip("10.9.0.60", &devip);
        d = inventory_find(st, devip);
        CHECK(d != NULL && d->hostname[0] == '\0');
    }
    {
        const char *ssdp =
            "NOTIFY * HTTP/1.1\r\n"
            "NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
            "USN: uuid:abc\r\n"
            "SERVER: Linux UPnP/1.0 MyTV\r\n"
            "FRIENDLYNAME: Living Room TV\r\n"
            "\r\n";
        n = build_l4(frame, 17, "02:00:00:00:00:22", "01:00:5e:7f:ff:fa",
                     "10.9.0.70", "239.255.255.250", 1900, 1900, 0,
                     (const uint8_t *)ssdp, strlen(ssdp));
        feed(st, frame, n, now, 1, 0);
        parse_ip("10.9.0.70", &devip);
        d = inventory_find(st, devip);
        CHECK(d != NULL && strcmp(d->hostname, "Living Room TV") == 0);
        found = 0;
        for (int i = 0; i < IDS_MAX_SERVICES; i++) {
            if (st->services[i].used && st->services[i].ip == devip &&
                strstr(st->services[i].stype, "MediaRenderer") != NULL &&
                strcmp(st->services[i].name, "Living Room TV") == 0)
                found = 1;
        }
        CHECK(found == 1);
    }
    {
        struct buf resp;
        parse_ip("10.9.0.50", &devip);
        db_log_event(st, now - (IDS_EVENT_RETAIN_SEC + 10), devip, "offline", "old");
        st->last_purge = 0;
        db_maintenance(st, now);
        CHECK(db_scalar(st, "SELECT COUNT(*) FROM events WHERE message='old'") == 0);
        CHECK(buf_init(&resp, 4096) == 0);
        CHECK(http_process(st, "GET /api/history?limit=20 HTTP/1.1\r\nHost: x\r\n\r\n", &resp) == 0);
        CHECK(strstr(resp.data, "hostname") != NULL);
        CHECK(strstr(resp.data, "Living") != NULL);
        buf_clear(&resp);
        CHECK(http_process(st,
                           "POST /api/devices/watch?ip=10.9.0.50&watched=0 HTTP/1.1\r\nHost: x\r\n\r\n",
                           &resp) == 0);
        CHECK(strstr(resp.data, "401") != NULL);
        snprintf(st->token, sizeof(st->token), "s3cret");
        buf_clear(&resp);
        CHECK(http_process(st,
                           "POST /api/devices/watch?ip=10.9.0.50&watched=0 HTTP/1.1\r\nHost: x\r\n\r\n",
                           &resp) == 0);
        CHECK(strstr(resp.data, "401") != NULL);
        buf_clear(&resp);
        CHECK(http_process(st,
                           "POST /api/devices/watch?ip=10.9.0.50&watched=0 HTTP/1.1\r\n"
                           "Host: x\r\nX-Ids-Token: s3cret\r\n\r\n",
                           &resp) == 0);
        CHECK(strstr(resp.data, "\"watched\":false") != NULL);
        d = inventory_find(st, devip);
        CHECK(d != NULL && d->watched == 0);
        st->gateway_down = 1;
        buf_clear(&resp);
        CHECK(http_process(st,
                           "GET /metrics HTTP/1.1\r\nHost: x\r\nX-Ids-Token: s3cret\r\n\r\n",
                           &resp) == 0);
        CHECK(strstr(resp.data, "ids_gateway_up 0") != NULL);
        CHECK(strstr(resp.data, "ids_notify_failures_total") != NULL);
        CHECK(strstr(resp.data, "ids_device_up{") == NULL);
        buf_free(&resp);
        st->token[0] = '\0';
    }
    {
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        socklen_t alen = sizeof(addr);
        char url[80];
        pid_t kid;
        int status = 1;
        CHECK(lfd >= 0);
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(0x7f000001);
        CHECK(bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
        CHECK(listen(lfd, 1) == 0);
        CHECK(getsockname(lfd, (struct sockaddr *)&addr, &alen) == 0);
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/ids", (unsigned)ntohs(addr.sin_port));
        CHECK(notify_set_url(st, url) == 0);
        CHECK(notify_set_url(st, "https://127.0.0.1/ids") != 0);
        CHECK(st->notify_on == 1);
        kid = fork();
        CHECK(kid >= 0);
        if (kid == 0) {
            char got[1024];
            int cfd = accept(lfd, NULL, NULL);
            ssize_t nread;
            const char *ok = "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            if (cfd < 0)
                _exit(2);
            nread = recv(cfd, got, sizeof(got) - 1, 0);
            if (nread <= 0)
                _exit(3);
            got[nread] = '\0';
            if (!strstr(got, "POST /ids") || !strstr(got, "probe down") || !strstr(got, "GATEWAY_DOWN"))
                _exit(4);
            send(cfd, ok, strlen(ok), MSG_NOSIGNAL);
            close(cfd);
            _exit(0);
        }
        alert_emit(st, ALERT_GATEWAY_DOWN, gw, "probe down", now);
        notify_drain(st);
        CHECK(waitpid(kid, &status, 0) == kid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        CHECK(st->notify_failures == 0);
        close(lfd);
    }
    ids_state_free(st);
}

static size_t add_dhcp_url(uint8_t *out, size_t n, const char *url) {
    size_t ulen = strlen(url);
    if (n == 0 || out[n - 1] != 255 || ulen > 200)
        return n;
    n--;
    out[n++] = 252;
    out[n++] = (uint8_t)ulen;
    memcpy(out + n, url, ulen);
    n += ulen;
    out[n++] = 255;
    return n;
}

static size_t build_ra(uint8_t *b, const char *mac) {
    size_t n = eth_hdr(b, "33:33:00:00:00:01", mac, 0x86dd);
    uint8_t *p = b + n;
    memset(p, 0, 56);
    p[0] = 0x60;
    p[5] = 16;
    p[6] = 58;
    p[7] = 255;
    p[8] = 0xfe;
    p[9] = 0x80;
    p[40] = 134;
    p[44] = 64;
    return n + 56;
}

static size_t dns_question(uint8_t *b, const char *name, int response) {
    size_t n;
    memset(b, 0, 64);
    if (response)
        b[2] = 0x84;
    b[5] = 1;
    n = 12 + put_dns_name(b + 12, name);
    b[n++] = 0;
    b[n++] = 1;
    b[n++] = 0;
    b[n++] = 1;
    return n;
}

static size_t nbns_question(uint8_t *b, const char *name, int response) {
    char raw[16];
    size_t nlen = strlen(name);
    memset(b, 0, 64);
    if (response)
        b[2] = 0x84;
    b[5] = 1;
    memset(raw, ' ', sizeof(raw));
    if (nlen > 15)
        nlen = 15;
    memcpy(raw, name, nlen);
    b[12] = 32;
    for (int i = 0; i < 16; i++) {
        b[13 + 2 * i] = (uint8_t)('A' + ((raw[i] >> 4) & 0x0f));
        b[14 + 2 * i] = (uint8_t)('A' + (raw[i] & 0x0f));
    }
    b[45] = 0;
    return 50;
}

static void test_lan_watch(void) {
    struct ids_state *st = fresh();
    uint8_t frame[1600];
    uint8_t dns[256];
    uint8_t dhcp[512];
    uint8_t mac[6];
    time_t now = 1700001000;
    size_t n, dn;
    uint32_t ip1 = 0, ip2 = 0;
    int kept = 0;
    char path[128];
    const char *ssdp =
        "NOTIFY * HTTP/1.1\r\n"
        "NT: urn:schemas-upnp-org:service:WANIPConnection:1\r\n"
        "USN: uuid:map\r\n"
        "\r\n";
    CHECK(st != NULL);

    n = build_ra(frame, "02:11:00:00:00:01");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_IPV6_RA] == 1);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_IPV6_RA] == 1);
    n = build_ra(frame, "02:11:00:00:00:02");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_IPV6_RA] == 2);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;
    n = build_ra(frame, "02:11:00:00:00:03");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_IPV6_RA] == 0);
    n = build_ra(frame, "02:11:00:00:00:04");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_IPV6_RA] == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    dn = dns_question(dns, "printer.local", 0);
    n = build_l4(frame, 17, "02:12:00:00:00:01", "ff:ff:ff:ff:ff:ff",
                 "10.71.0.2", "224.0.0.252", 5355, 5355, 0, dns, dn);
    feed(st, frame, n, now, 1, 0);
    dn = dns_question(dns, "printer.local", 1);
    n = build_l4(frame, 17, "02:12:00:00:00:01", "ff:ff:ff:ff:ff:ff",
                 "10.71.0.2", "224.0.0.252", 5355, 5355, 0, dns, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NAME_REPLY] == 0);
    n = build_l4(frame, 17, "02:12:00:00:00:02", "ff:ff:ff:ff:ff:ff",
                 "10.71.0.3", "224.0.0.252", 5355, 5355, 0, dns, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NAME_REPLY] == 1);
    dn = dns_question(dns, "files.local", 1);
    n = build_l4(frame, 17, "02:12:00:00:00:09", "ff:ff:ff:ff:ff:ff",
                 "10.71.0.9", "224.0.0.252", 5355, 5355, 0, dns, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NAME_REPLY] == 2);
    dn = nbns_question(dns, "WPAD", 1);
    n = build_l4(frame, 17, "02:12:00:00:00:08", "ff:ff:ff:ff:ff:ff",
                 "10.71.0.8", "255.255.255.255", 137, 137, 0, dns, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_NAME_REPLY] == 3);
    CHECK(st->stats.alerts[ALERT_WPAD] == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;
    parse_mac("aa:bb:cc:dd:ee:01", st->gateway_mac);
    st->have_gateway_mac = 1;
    dn = build_dhcp(dhcp, 2, "10:20:30:40:50:60", "10.72.0.20", NULL, "10.72.0.1", NULL);
    dn = add_dhcp_url(dhcp, dn, "http://10.72.0.1/wpad.dat");
    n = build_l4(frame, 17, "aa:bb:cc:dd:ee:01", "ff:ff:ff:ff:ff:ff",
                 "10.72.0.1", "255.255.255.255", 67, 68, 0, dhcp, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_WPAD] == 0);
    dn = build_dhcp(dhcp, 2, "10:20:30:40:50:61", "10.72.0.21", NULL, "10.72.0.9", NULL);
    dn = add_dhcp_url(dhcp, dn, "http://10.72.0.9/wpad.dat");
    n = build_l4(frame, 17, "11:22:33:44:55:66", "ff:ff:ff:ff:ff:ff",
                 "10.72.0.9", "255.255.255.255", 67, 68, 0, dhcp, dn);
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_WPAD] == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    parse_ip("10.73.0.1", &st->gateway_ip);
    parse_mac("aa:bb:cc:00:00:01", st->gateway_mac);
    st->have_gateway_mac = 1;
    n = build_arp(frame, 1, "aa:bb:cc:00:00:01",
                  "aa:bb:cc:00:00:01", "10.73.0.1",
                  "00:00:00:00:00:00", "10.73.0.40");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_DARK_PROBE] == 0);
    n = build_arp(frame, 1, "aa:bb:cc:00:00:02",
                  "aa:bb:cc:00:00:02", "10.73.0.2",
                  "00:00:00:00:00:00", "10.73.0.40");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_DARK_PROBE] == 1);
    n = build_arp(frame, 1, "aa:bb:cc:00:00:09",
                  "aa:bb:cc:00:00:09", "10.73.0.9",
                  "00:00:00:00:00:00", "10.73.0.2");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_DARK_PROBE] == 1);
    parse_ip("10.73.0.99", &st->dark_ip);
    st->have_dark = 1;
    n = build_arp(frame, 1, "aa:bb:cc:00:00:01",
                  "aa:bb:cc:00:00:01", "10.73.0.1",
                  "00:00:00:00:00:00", "10.73.0.99");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_DARK_PROBE] == 2);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    for (int i = 1; i <= 4; i++) {
        char macs[20], ips[32];
        snprintf(macs, sizeof(macs), "02:14:00:00:00:%02x", i);
        snprintf(ips, sizeof(ips), "10.74.0.%d", i);
        n = build_arp(frame, 2, macs, macs, ips, "00:00:00:00:00:00", "10.74.0.200");
        feed(st, frame, n, now, 1, 0);
    }
    CHECK(st->stats.alerts[ALERT_MAC_BURST] == 0);
    n = build_arp(frame, 2, "02:14:00:00:00:05", "02:14:00:00:00:05", "10.74.0.5",
                  "00:00:00:00:00:00", "10.74.0.200");
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_MAC_BURST] == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    n = build_l4(frame, 17, "02:15:00:00:00:01", "01:00:5e:7f:ff:fa",
                 "10.75.0.8", "239.255.255.250", 1900, 1900, 0,
                 (const uint8_t *)ssdp, strlen(ssdp));
    feed(st, frame, n, now, 1, 0);
    CHECK(st->stats.alerts[ALERT_UPNP] == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;
    parse_mac("02:16:00:00:00:01", mac);
    parse_ip("10.76.0.10", &ip1);
    parse_ip("10.76.0.11", &ip2);
    CHECK(inventory_add_service(st, ip1, mac, "Living", "_http._tcp", 80, now, 1) == 1);
    parse_mac("02:16:00:00:00:02", mac);
    CHECK(inventory_add_service(st, ip2, mac, "Living", "_http._tcp", 80, now, 1) == -1);
    CHECK(st->stats.alerts[ALERT_SERVICE_CONFLICT] == 1);
    CHECK(st->stats.alerts[ALERT_NEW_DEVICE] == 0);
    for (int i = 0; i < IDS_MAX_SERVICES; i++) {
        if (st->services[i].used && st->services[i].ip == ip1 &&
            strcmp(st->services[i].name, "Living") == 0)
            kept = 1;
        if (st->services[i].used && st->services[i].ip == ip2)
            CHECK(0);
    }
    CHECK(kept == 1);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    snprintf(path, sizeof(path), "/tmp/ids-bad-%d.txt", (int)getpid());
    {
        FILE *f = fopen(path, "w");
        CHECK(f != NULL);
        if (f) {
            fputs("# comment\n\nevil.example\n", f);
            fclose(f);
        }
    }
    CHECK(badname_load(st, path) == 0);
    CHECK(badname_load(st, "/tmp/ids-bad-missing-no-such") != 0);
    CHECK(st->nbad_names == 1);
    dn = dns_question(dns, "host.evil.example", 0);
    n = build_l4(frame, 17, "02:17:00:00:00:01", "02:17:00:00:00:02",
                 "10.77.0.2", "10.77.0.1", 12000, 53, 0, dns, dn);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_BAD_DNS] == 1);
    dn = dns_question(dns, "notevil.example", 0);
    n = build_l4(frame, 17, "02:17:00:00:00:01", "02:17:00:00:00:02",
                 "10.77.0.2", "10.77.0.1", 12001, 53, 0, dns, dn);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_BAD_DNS] == 1);
    dn = dns_question(dns, "wpad.lan", 0);
    n = build_l4(frame, 17, "02:17:00:00:00:01", "02:17:00:00:00:02",
                 "10.77.0.2", "10.77.0.1", 12002, 53, 0, dns, dn);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_WPAD] == 1);
    unlink(path);

    n = build_l4(frame, 6, "02:17:00:00:00:03", "02:17:00:00:00:04",
                 "10.77.0.3", "10.77.0.40", 40000, 23, 0x02, NULL, 0);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_CLEARTEXT] == 0);
    n = build_l4(frame, 6, "02:17:00:00:00:03", "02:17:00:00:00:04",
                 "10.77.0.3", "10.77.0.40", 40000, 23, 0x10, NULL, 0);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_CLEARTEXT] == 1);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_CLEARTEXT] == 1);
    n = build_l4(frame, 6, "02:17:00:00:00:03", "02:17:00:00:00:05",
                 "10.77.0.3", "10.77.0.41", 40000, 80, 0x10, NULL, 0);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_CLEARTEXT] == 2);
    ids_state_free(st);

    st = fresh();
    CHECK(st != NULL);
    st->learn_sec = 3600;
    st->stats.start = now;
    n = build_l4(frame, 6, "02:18:00:00:00:01", "02:18:00:00:00:02",
                 "10.78.0.2", "10.78.0.3", 41000, 21, 0x10, NULL, 0);
    feed(st, frame, n, now, 0, 1);
    CHECK(st->stats.alerts[ALERT_CLEARTEXT] == 0);
    st->learn_sec = 0;
    feed(st, frame, n, now + 10, 0, 1);
    CHECK(st->stats.alerts[ALERT_CLEARTEXT] == 0);
    ids_state_free(st);
}

int main(void) {
    test_oui_and_names();
    test_learning_and_conflict();
    test_new_device_and_gateway();
    test_unsolicited();
    test_persist();
    test_dhcp_mdns_sweep();
    test_flows_and_dns();
    test_purge_http_ring();
    test_cli_devices();
    test_sll_and_mismatch();
    test_traffic_analysis();
    test_sensor();
    test_lan_watch();
    printf("%d passed, %d failed\n", g_passed, g_failed);
    return g_failed ? 1 : 0;
}
