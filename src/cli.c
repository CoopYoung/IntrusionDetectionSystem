#include "ids.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

void ids_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s [options]              Run the capture daemon\n"
            "  %s devices [-d dbpath]    Print the device inventory\n"
            "  %s watch [-d dbpath] ip   Watch a known device for silence\n"
            "  %s unwatch [-d dbpath] ip Stop watching a device\n"
            "\n"
            "Options:\n"
            "  -i iface     Capture interface (default %s)\n"
            "  -m iface     Mirror or inline interface for unicast flows\n"
            "  -d dbpath    SQLite path (default %s)\n"
            "  -t seconds   Learn time when the database has no devices (default %d)\n"
            "  -g mac       Gateway MAC (aa:bb:cc:dd:ee:ff)\n"
            "  -G ip        Gateway IP\n"
            "  -b addr      HTTP bind address (default %s)\n"
            "  -p port      HTTP port (default %d, 0 disables)\n"
            "  -T token     Require X-Ids-Token or Authorization: Bearer\n"
            "  -w dir       Dashboard directory (default %s)\n"
            "  -r dir       Alert pcap directory (default %s)\n"
            "  -N url       POST alerts as JSON to http://host:port/path\n"
            "  -D ip        Dark address: alert on any ARP who-has for it\n"
            "  -B path      File of DNS names to alert on, one per line\n"
            "  -h           Help\n"
            "\n"
            "A WiFi client only sees broadcasts and its own traffic. Pass -m when\n"
            "the interface is a mirror port or the same NIC is inline.\n",
            prog, prog, prog, prog, IDS_DEFAULT_IFACE, IDS_DEFAULT_DB, IDS_DEFAULT_LEARN_SEC,
            IDS_DEFAULT_BIND, IDS_DEFAULT_HTTP_PORT, IDS_DEFAULT_DASHBOARD, IDS_DEFAULT_RING);
}

int cmd_devices(int argc, char **argv) {
    const char *dbpath = IDS_DEFAULT_DB;
    int opt;
    struct ids_state *st;
    sqlite3_stmt *stmt = NULL;
    int rows = 0;
    time_t now = time(NULL);
    optind = 1;
    while ((opt = getopt(argc, argv, "d:h")) != -1) {
        switch (opt) {
        case 'd':
            dbpath = optarg;
            break;
        default:
            ids_usage(argv[0]);
            return 1;
        }
    }
    st = ids_state_new();
    if (!st)
        return 1;
    snprintf(st->dbpath, sizeof(st->dbpath), "%s", dbpath);
    if (db_open(st) != 0) {
        ids_state_free(st);
        return 1;
    }
    const char *sql =
        "SELECT ip, mac, trusted_mac, hostname, vendor, first_seen, last_seen, watched "
        "FROM devices ORDER BY last_seen DESC;";
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        fprintf(stderr, "devices: %s\n", sqlite3_errmsg(st->db));
        ids_state_free(st);
        return 1;
    }
    printf("%-8s %-5s %-16s %-48s %-16s %-20s %-19s %-19s\n",
           "STATE", "WATCH", "IP", "MAC", "VENDOR", "HOSTNAME", "FIRST SEEN", "LAST SEEN");
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *ip = (const char *)sqlite3_column_text(stmt, 0);
        const char *mac = (const char *)sqlite3_column_text(stmt, 1);
        const char *trusted = (const char *)sqlite3_column_text(stmt, 2);
        const char *host = (const char *)sqlite3_column_text(stmt, 3);
        const char *vendor = (const char *)sqlite3_column_text(stmt, 4);
        time_t first = (time_t)sqlite3_column_int64(stmt, 5);
        time_t last = (time_t)sqlite3_column_int64(stmt, 6);
        int watched = sqlite3_column_int(stmt, 7);
        char mac_col[80], first_s[32], last_s[32];
        const char *state = (now >= last && now - last < IDS_STALE_SEC) ? "online" : "offline";
        if (mac && mac[0] && trusted && trusted[0] && strcmp(mac, trusted) != 0)
            snprintf(mac_col, sizeof(mac_col), "%.17s (trusted %.17s)", mac, trusted);
        else if (mac && mac[0])
            snprintf(mac_col, sizeof(mac_col), "%.17s", mac);
        else
            snprintf(mac_col, sizeof(mac_col), "-");
        format_time(first, first_s, sizeof(first_s));
        format_time(last, last_s, sizeof(last_s));
        printf("%-8s %-5s %-16.16s %-48s %-16.16s %-20.20s %-19s %-19s\n",
               state,
               watched ? "yes" : "-",
               ip ? ip : "-",
               mac_col,
               vendor && vendor[0] ? vendor : "-",
               host && host[0] ? host : "-",
               first_s, last_s);
        rows++;
    }
    sqlite3_finalize(stmt);
    if (rows == 0)
        printf("no devices\n");
    else
        printf("%d device%s\n", rows, rows == 1 ? "" : "s");
    ids_state_free(st);
    return 0;
}

int cmd_watch(int argc, char **argv, int on) {
    const char *dbpath = IDS_DEFAULT_DB;
    int opt;
    struct ids_state *st;
    uint32_t ip = 0;
    optind = 1;
    while ((opt = getopt(argc, argv, "d:h")) != -1) {
        switch (opt) {
        case 'd':
            dbpath = optarg;
            break;
        default:
            ids_usage(argv[0]);
            return 1;
        }
    }
    if (optind >= argc || !parse_ip(argv[optind], &ip) || !ip_is_host(ip)) {
        fprintf(stderr, "usage: idsd %s [-d dbpath] ip\n", on ? "watch" : "unwatch");
        return 1;
    }
    st = ids_state_new();
    if (!st)
        return 1;
    snprintf(st->dbpath, sizeof(st->dbpath), "%s", dbpath);
    if (db_open(st) != 0 || db_load_devices(st) != 0) {
        ids_state_free(st);
        return 1;
    }
    if (inventory_set_watched(st, ip, on) != 0) {
        fprintf(stderr, "unknown device %s\n", argv[optind]);
        ids_state_free(st);
        return 1;
    }
    printf("%s %s\n", on ? "watching" : "unwatched", argv[optind]);
    ids_state_free(st);
    return 0;
}
