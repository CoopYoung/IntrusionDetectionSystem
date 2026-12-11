#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/if_ether.h>
#include <pcap.h>
#include <sqlite3.h>

#define SNAPLEN 2048
#define MAX_DEVICES 128
#define DEFAULT_LEARN_SEC 60
#define DEFAULT_IFACE "wlan0"
#define DEFAULT_DB "/var/lib/arp_ids.db"

struct device {
    uint32_t ip;          /* network order */
    uint8_t mac[6];
    time_t first;
    time_t last;
    int seen;
};

struct state {
    struct device devices[MAX_DEVICES];
    int ndevices;
    time_t start;
    int learn_sec;
    uint8_t gateway_mac[6];
    int have_gateway;
    sqlite3 *db;
    pcap_t *handle;
};

static volatile int running = 1;

static struct state *g_state = NULL;

static void sig_handler(int sig) {
    (void)sig;
    running = 0;
    if (g_state && g_state->handle)
        pcap_breakloop(g_state->handle);
}

static int mac_equal(const uint8_t *a, const uint8_t *b) {
    return memcmp(a, b, 6) == 0;
}

static void mac_to_str(const uint8_t *mac, char *out) {
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static int parse_mac(const char *s, uint8_t *mac) {
    return sscanf(s, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
                  &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 6;
}

static struct device *find_device(struct state *st, uint32_t ip) {
    for (int i = 0; i < st->ndevices; i++) {
        if (st->devices[i].seen && st->devices[i].ip == ip)
            return &st->devices[i];
    }
    return NULL;
}

static struct device *add_or_update(struct state *st, uint32_t ip, const uint8_t *mac, time_t now) {
    struct device *d = find_device(st, ip);
    if (d) {
        d->last = now;
        return d;
    }
    if (st->ndevices >= MAX_DEVICES)
        return NULL;
    d = &st->devices[st->ndevices++];
    d->ip = ip;
    memcpy(d->mac, mac, 6);
    d->first = d->last = now;
    d->seen = 1;
    return d;
}

static void log_packet(struct state *st, const char *op, const char *spa, const char *sha,
                       const char *tpa, const char *tha, time_t ts) {
    const char *sql = "INSERT INTO packets (ts, op, spa, sha, tpa, tha) VALUES (?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return;
    sqlite3_bind_int64(stmt, 1, ts);
    sqlite3_bind_text(stmt, 2, op, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, spa, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 4, sha, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 5, tpa, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 6, tha, -1, SQLITE_STATIC);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
}

static void log_alert(struct state *st, const char *type, const char *msg, time_t ts) {
    const char *sql = "INSERT INTO alerts (ts, type, message) VALUES (?, ?, ?);";
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return;
    sqlite3_bind_int64(stmt, 1, ts);
    sqlite3_bind_text(stmt, 2, type, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 3, msg, -1, SQLITE_STATIC);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    fprintf(stderr, "[ALERT] %s: %s\n", type, msg);
}

static void pkt_handler(u_char *user, const struct pcap_pkthdr *hdr, const u_char *packet) {
    struct state *st = (struct state *)user;
    if (!running)
        return;

    int offset = 14; /* Ethernet */
    if (hdr->caplen < offset + sizeof(struct ether_arp))
        return;

    const struct ether_arp *arp = (const struct ether_arp *)(packet + offset);
    if (ntohs(arp->ea_hdr.ar_hrd) != ARPHRD_ETHER ||
        ntohs(arp->ea_hdr.ar_pro) != ETH_P_IP ||
        arp->ea_hdr.ar_hln != 6 || arp->ea_hdr.ar_pln != 4)
        return;

    uint16_t op = ntohs(arp->ea_hdr.ar_op);
    uint32_t spa = *(uint32_t *)arp->arp_spa;
    uint32_t tpa = *(uint32_t *)arp->arp_tpa;
    const uint8_t *sha = arp->arp_sha;
    const uint8_t *tha = arp->arp_tha;

    char spa_str[INET_ADDRSTRLEN], tpa_str[INET_ADDRSTRLEN];
    char sha_str[18], tha_str[18];
    inet_ntop(AF_INET, &spa, spa_str, sizeof(spa_str));
    inet_ntop(AF_INET, &tpa, tpa_str, sizeof(tpa_str));
    mac_to_str(sha, sha_str);
    mac_to_str(tha, tha_str);

    const char *opstr = (op == ARPOP_REQUEST) ? "REQ" :
                        (op == ARPOP_REPLY && spa == tpa) ? "GRAT" : "REP";

    time_t now = hdr->ts.tv_sec;
    log_packet(st, opstr, spa_str, sha_str, tpa_str, tha_str, now);

    int learning = (now - st->start) < st->learn_sec;

    struct device *d = add_or_update(st, spa, sha, now);
    if (!d)
        return;

    if (learning) {
        /* just build baseline */
        return;
    }

    /* After learning: detect conflicts */
    if (!mac_equal(d->mac, sha)) {
        char msg[256];
        char old_mac[18];
        mac_to_str(d->mac, old_mac);
        snprintf(msg, sizeof(msg), "IP %s changed MAC from %s to %s", spa_str, old_mac, sha_str);
        log_alert(st, "MAC_CONFLICT", msg, now);
        /* update to new MAC so we don't spam forever */
        memcpy(d->mac, sha, 6);
    }

    /* Gratuitous ARP from unexpected source */
    if (op == ARPOP_REPLY && spa == tpa) {
        if (st->have_gateway && !mac_equal(sha, st->gateway_mac)) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Gratuitous ARP for %s from non-gateway MAC %s", spa_str, sha_str);
            log_alert(st, "GRAT_ARP", msg, now);
        } else if (!st->have_gateway) {
            /* if we never set a gateway, still flag unexpected GRATs after learning */
            char msg[256];
            snprintf(msg, sizeof(msg), "Gratuitous ARP for %s from %s", spa_str, sha_str);
            log_alert(st, "GRAT_ARP", msg, now);
        }
    }
}

static int init_db(sqlite3 *db) {
    const char *sql =
        "CREATE TABLE IF NOT EXISTS packets ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  op TEXT,"
        "  spa TEXT, sha TEXT,"
        "  tpa TEXT, tha TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS alerts ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  type TEXT,"
        "  message TEXT"
        ");";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "DB init: %s\n", err);
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [-i iface] [-d dbpath] [-t learn_seconds] [-g gateway_mac]\n"
        "  -i  interface (default %s)\n"
        "  -d  SQLite database path (default %s)\n"
        "  -t  baseline learning time in seconds (default %d)\n"
        "  -g  known gateway MAC (aa:bb:cc:dd:ee:ff) to ignore for GRAT alerts\n",
        prog, DEFAULT_IFACE, DEFAULT_DB, DEFAULT_LEARN_SEC);
}

int main(int argc, char **argv) {
    const char *iface = DEFAULT_IFACE;
    const char *dbpath = DEFAULT_DB;
    int learn_sec = DEFAULT_LEARN_SEC;
    uint8_t gw_mac[6] = {0};
    int have_gw = 0;

    int opt;
    while ((opt = getopt(argc, argv, "i:d:t:g:h")) != -1) {
        switch (opt) {
        case 'i': iface = optarg; break;
        case 'd': dbpath = optarg; break;
        case 't': learn_sec = atoi(optarg); break;
        case 'g':
            if (!parse_mac(optarg, gw_mac)) {
                fprintf(stderr, "Invalid MAC: %s\n", optarg);
                return 1;
            }
            have_gw = 1;
            break;
        case 'h':
        default:
            usage(argv[0]);
            return 1;
        }
    }

    struct state st = {0};
    g_state = &st;
    st.learn_sec = learn_sec;
    st.start = time(NULL);
    st.have_gateway = have_gw;
    if (have_gw)
        memcpy(st.gateway_mac, gw_mac, 6);

    if (sqlite3_open(dbpath, &st.db) != SQLITE_OK) {
        fprintf(stderr, "Cannot open DB %s: %s\n", dbpath, sqlite3_errmsg(st.db));
        return 1;
    }
    if (init_db(st.db) != 0) {
        sqlite3_close(st.db);
        return 1;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    st.handle = pcap_open_live(iface, SNAPLEN, 1, 1000, errbuf);
    if (!st.handle) {
        fprintf(stderr, "pcap_open_live(%s): %s\n", iface, errbuf);
        sqlite3_close(st.db);
        return 1;
    }

    struct bpf_program fp;
    if (pcap_compile(st.handle, &fp, "arp", 1, PCAP_NETMASK_UNKNOWN) == -1 ||
        pcap_setfilter(st.handle, &fp) == -1) {
        fprintf(stderr, "filter error: %s\n", pcap_geterr(st.handle));
        pcap_close(st.handle);
        sqlite3_close(st.db);
        return 1;
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    printf("ARP IDS started on %s, learning for %d s, db=%s\n", iface, learn_sec, dbpath);
    if (have_gw) {
        char m[18];
        mac_to_str(gw_mac, m);
        printf("Gateway MAC set to %s\n", m);
    }

    while (running) {
        int rc = pcap_dispatch(st.handle, 32, pkt_handler, (u_char *)&st);
        if (rc < 0)
            break;
    }

    pcap_freecode(&fp);
    pcap_close(st.handle);
    sqlite3_close(st.db);
    printf("Stopped.\n");
    return 0;
}
