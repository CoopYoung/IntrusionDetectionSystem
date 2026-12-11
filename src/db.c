#include "ids.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int ensure_parent(const char *path) {
    char tmp[512];
    if (!path || strcmp(path, ":memory:") == 0)
        return 0;
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp)
        return 0;
    *slash = '\0';
    if (mkdir(tmp, 0755) == 0 || errno == EEXIST)
        return 0;
    fprintf(stderr, "mkdir %s: %s\n", tmp, strerror(errno));
    return -1;
}

static int exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "sqlite: %s\n", err ? err : "exec failed");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

int db_open(struct ids_state *st) {
    if (ensure_parent(st->dbpath) != 0)
        return -1;
    if (sqlite3_open(st->dbpath, &st->db) != SQLITE_OK) {
        fprintf(stderr, "Cannot open DB %s: %s\n",
                st->dbpath, st->db ? sqlite3_errmsg(st->db) : "open failed");
        return -1;
    }
    sqlite3_busy_timeout(st->db, 2000);
    /* :memory: databases reject WAL. A file database should use it so a
       concurrent `idsd devices` can read while the daemon writes. */
    char *err = NULL;
    if (sqlite3_exec(st->db, "PRAGMA journal_mode=WAL;", NULL, NULL, &err) != SQLITE_OK)
        sqlite3_free(err);
    sqlite3_exec(st->db, "PRAGMA synchronous=NORMAL;", NULL, NULL, NULL);

    const char *schema =
        "CREATE TABLE IF NOT EXISTS packets ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  op TEXT,"
        "  spa TEXT, sha TEXT,"
        "  tpa TEXT, tha TEXT"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts);"
        "CREATE TABLE IF NOT EXISTS alerts ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  type TEXT,"
        "  message TEXT"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);"
        "CREATE TABLE IF NOT EXISTS devices ("
        "  ip TEXT PRIMARY KEY,"
        "  mac TEXT,"
        "  trusted_mac TEXT,"
        "  hostname TEXT,"
        "  vendor TEXT,"
        "  first_seen INTEGER,"
        "  last_seen INTEGER,"
        "  watched INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS events ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  ip TEXT,"
        "  kind TEXT,"
        "  message TEXT"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);"
        "CREATE TABLE IF NOT EXISTS services ("
        "  ip TEXT NOT NULL,"
        "  name TEXT NOT NULL,"
        "  stype TEXT NOT NULL,"
        "  port INTEGER NOT NULL,"
        "  last_seen INTEGER NOT NULL,"
        "  PRIMARY KEY (ip, name, stype)"
        ");"
        "CREATE TABLE IF NOT EXISTS flows ("
        "  src_ip TEXT NOT NULL,"
        "  dst_ip TEXT NOT NULL,"
        "  src_port INTEGER NOT NULL,"
        "  dst_port INTEGER NOT NULL,"
        "  proto INTEGER NOT NULL,"
        "  bytes INTEGER NOT NULL,"
        "  packets INTEGER NOT NULL,"
        "  first_seen INTEGER NOT NULL,"
        "  last_seen INTEGER NOT NULL,"
        "  PRIMARY KEY (src_ip, dst_ip, src_port, dst_port, proto)"
        ");"
        "CREATE TABLE IF NOT EXISTS dns_queries ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  src_ip TEXT,"
        "  qname TEXT"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_queries(ts);";
    if (exec_sql(st->db, schema) != 0)
        return -1;
    /* Databases created before the watch column still need it. Duplicate-column
       errors on a fresh schema are ignored. */
    {
        char *alter_err = NULL;
        if (sqlite3_exec(st->db,
                         "ALTER TABLE devices ADD COLUMN watched INTEGER NOT NULL DEFAULT 0;",
                         NULL, NULL, &alter_err) != SQLITE_OK)
            sqlite3_free(alter_err);
    }

    const char *packet_sql =
        "INSERT INTO packets (ts, op, spa, sha, tpa, tha) VALUES (?,?,?,?,?,?);";
    const char *alert_sql =
        "INSERT INTO alerts (ts, type, message) VALUES (?,?,?);";
    const char *upd_dev =
        "UPDATE devices SET mac=?, trusted_mac=?, hostname=?, vendor=?, last_seen=?, watched=? WHERE ip=?;";
    const char *ins_dev =
        "INSERT INTO devices (ip, mac, trusted_mac, hostname, vendor, first_seen, last_seen, watched)"
        " VALUES (?,?,?,?,?,?,?,?);";
    const char *upd_flow =
        "UPDATE flows SET bytes=?, packets=?, last_seen=? "
        "WHERE src_ip=? AND dst_ip=? AND src_port=? AND dst_port=? AND proto=?;";
    const char *ins_flow =
        "INSERT INTO flows (src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, first_seen, last_seen)"
        " VALUES (?,?,?,?,?,?,?,?,?);";
    const char *ins_dns =
        "INSERT INTO dns_queries (ts, src_ip, qname) VALUES (?,?,?);";

    if (sqlite3_prepare_v2(st->db, packet_sql, -1, &st->ins_packet, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(st->db, alert_sql, -1, &st->ins_alert, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(st->db, upd_dev, -1, &st->upd_device, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(st->db, ins_dev, -1, &st->ins_device, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(st->db, upd_flow, -1, &st->upd_flow, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(st->db, ins_flow, -1, &st->ins_flow, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(st->db, ins_dns, -1, &st->ins_dns, NULL) != SQLITE_OK) {
        fprintf(stderr, "sqlite prepare: %s\n", sqlite3_errmsg(st->db));
        return -1;
    }
    return 0;
}

void db_close(struct ids_state *st) {
    if (!st || !st->db)
        return;
    sqlite3_finalize(st->ins_packet);
    sqlite3_finalize(st->ins_alert);
    sqlite3_finalize(st->upd_device);
    sqlite3_finalize(st->ins_device);
    sqlite3_finalize(st->upd_flow);
    sqlite3_finalize(st->ins_flow);
    sqlite3_finalize(st->ins_dns);
    st->ins_packet = NULL;
    st->ins_alert = NULL;
    st->upd_device = NULL;
    st->ins_device = NULL;
    st->upd_flow = NULL;
    st->ins_flow = NULL;
    st->ins_dns = NULL;
    sqlite3_wal_checkpoint(st->db, NULL);
    sqlite3_close(st->db);
    st->db = NULL;
}

static void bind_text(sqlite3_stmt *stmt, int idx, const char *s) {
    sqlite3_bind_text(stmt, idx, s ? s : "", -1, SQLITE_TRANSIENT);
}

void db_log_packet(struct ids_state *st, time_t ts, const char *op,
                   const char *spa, const char *sha,
                   const char *tpa, const char *tha) {
    sqlite3_stmt *stmt = st->ins_packet;
    if (!stmt)
        return;
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)ts);
    bind_text(stmt, 2, op);
    bind_text(stmt, 3, spa);
    bind_text(stmt, 4, sha);
    bind_text(stmt, 5, tpa);
    bind_text(stmt, 6, tha);
    if (sqlite3_step(stmt) != SQLITE_DONE)
        fprintf(stderr, "packet insert: %s\n", sqlite3_errmsg(st->db));
}

int db_save_device(struct ids_state *st, const struct device *d) {
    char mac[18], trusted[18];
    char ipbuf[64];
    ip_to_str(d->ip, ipbuf, sizeof(ipbuf));
    if (d->have_mac)
        mac_to_str(d->mac, mac, sizeof(mac));
    else
        mac[0] = '\0';
    if (d->have_trusted)
        mac_to_str(d->trusted_mac, trusted, sizeof(trusted));
    else
        trusted[0] = '\0';

    sqlite3_stmt *upd = st->upd_device;
    sqlite3_reset(upd);
    sqlite3_clear_bindings(upd);
    bind_text(upd, 1, mac);
    bind_text(upd, 2, trusted);
    bind_text(upd, 3, d->hostname);
    bind_text(upd, 4, d->vendor);
    sqlite3_bind_int64(upd, 5, (sqlite3_int64)d->last_seen);
    sqlite3_bind_int(upd, 6, d->watched ? 1 : 0);
    bind_text(upd, 7, ipbuf);
    if (sqlite3_step(upd) != SQLITE_DONE) {
        fprintf(stderr, "device update: %s\n", sqlite3_errmsg(st->db));
        return -1;
    }
    if (sqlite3_changes(st->db) > 0)
        return 0;

    sqlite3_stmt *ins = st->ins_device;
    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    bind_text(ins, 1, ipbuf);
    bind_text(ins, 2, mac);
    bind_text(ins, 3, trusted);
    bind_text(ins, 4, d->hostname);
    bind_text(ins, 5, d->vendor);
    sqlite3_bind_int64(ins, 6, (sqlite3_int64)d->first_seen);
    sqlite3_bind_int64(ins, 7, (sqlite3_int64)d->last_seen);
    sqlite3_bind_int(ins, 8, d->watched ? 1 : 0);
    if (sqlite3_step(ins) != SQLITE_DONE) {
        fprintf(stderr, "device insert: %s\n", sqlite3_errmsg(st->db));
        return -1;
    }
    return 0;
}

int db_load_devices(struct ids_state *st) {
    const char *sql =
        "SELECT ip, mac, trusted_mac, hostname, vendor, first_seen, last_seen, watched "
        "FROM devices ORDER BY last_seen;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        fprintf(stderr, "device load: %s\n", sqlite3_errmsg(st->db));
        return -1;
    }
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        if (st->ndevices >= IDS_MAX_DEVICES) {
            fprintf(stderr, "device table full while loading\n");
            break;
        }
        const char *ip_s = (const char *)sqlite3_column_text(stmt, 0);
        const char *mac_s = (const char *)sqlite3_column_text(stmt, 1);
        const char *trusted_s = (const char *)sqlite3_column_text(stmt, 2);
        const char *host = (const char *)sqlite3_column_text(stmt, 3);
        const char *vendor = (const char *)sqlite3_column_text(stmt, 4);
        uint32_t ip = 0;
        if (!ip_s || !parse_ip(ip_s, &ip) || !ip_is_host(ip))
            continue;
        struct device *d = &st->devices[st->ndevices];
        memset(d, 0, sizeof(*d));
        d->used = 1;
        d->ip = ip;
        if (mac_s && parse_mac(mac_s, d->mac) && !mac_is_zero(d->mac))
            d->have_mac = 1;
        if (trusted_s && parse_mac(trusted_s, d->trusted_mac) && !mac_is_zero(d->trusted_mac))
            d->have_trusted = 1;
        else if (d->have_mac) {
            memcpy(d->trusted_mac, d->mac, 6);
            d->have_trusted = 1;
        }
        ids_copy_name(d->hostname, sizeof(d->hostname), host);
        ids_copy_name(d->vendor, sizeof(d->vendor), vendor);
        d->first_seen = (time_t)sqlite3_column_int64(stmt, 5);
        d->last_seen = (time_t)sqlite3_column_int64(stmt, 6);
        d->watched = sqlite3_column_int(stmt, 7) ? 1 : 0;
        d->last_saved = d->last_seen;
        st->ndevices++;

        if (st->gateway_ip && ip == st->gateway_ip && d->have_trusted && !st->have_gateway_mac) {
            memcpy(st->gateway_mac, d->trusted_mac, 6);
            st->have_gateway_mac = 1;
        }
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc != SQLITE_DONE && rc != SQLITE_ROW)
        return -1;
    if (st->ndevices > 0)
        st->had_baseline = 1;
    {
        const char *svc_sql = "SELECT ip, name, stype, port, last_seen FROM services;";
        if (sqlite3_prepare_v2(st->db, svc_sql, -1, &stmt, NULL) != SQLITE_OK) {
            fprintf(stderr, "service load: %s\n", sqlite3_errmsg(st->db));
            return -1;
        }
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            const char *ip_s = (const char *)sqlite3_column_text(stmt, 0);
            const char *name = (const char *)sqlite3_column_text(stmt, 1);
            const char *stype = (const char *)sqlite3_column_text(stmt, 2);
            unsigned port = (unsigned)sqlite3_column_int(stmt, 3);
            time_t seen = (time_t)sqlite3_column_int64(stmt, 4);
            uint32_t ip = 0;
            if (!ip_s || !parse_ip(ip_s, &ip))
                continue;
            inventory_add_service(st, ip, NULL, name ? name : "", stype ? stype : "",
                                  port, seen, 0);
        }
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE && rc != SQLITE_ROW)
            return -1;
    }
    return 0;
}

void db_log_dns(struct ids_state *st, time_t ts, uint32_t src, const char *qname) {
    if (!st->ins_dns)
        return;
    char ip[64];
    ip_to_str(src, ip, sizeof(ip));
    sqlite3_reset(st->ins_dns);
    sqlite3_clear_bindings(st->ins_dns);
    sqlite3_bind_int64(st->ins_dns, 1, (sqlite3_int64)ts);
    bind_text(st->ins_dns, 2, ip);
    bind_text(st->ins_dns, 3, qname);
    if (sqlite3_step(st->ins_dns) != SQLITE_DONE)
        fprintf(stderr, "dns insert: %s\n", sqlite3_errmsg(st->db));
}

void db_log_event(struct ids_state *st, time_t ts, uint32_t ip, const char *kind, const char *message) {
    char ips[64];
    sqlite3_stmt *stmt = NULL;
    const char *sql = "INSERT INTO events (ts, ip, kind, message) VALUES (?,?,?,?);";
    if (!st || !st->db)
        return;
    ip_to_str(ip, ips, sizeof(ips));
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        fprintf(stderr, "event prepare: %s\n", sqlite3_errmsg(st->db));
        return;
    }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)ts);
    bind_text(stmt, 2, ips);
    bind_text(stmt, 3, kind);
    bind_text(stmt, 4, message);
    if (sqlite3_step(stmt) != SQLITE_DONE)
        fprintf(stderr, "event insert: %s\n", sqlite3_errmsg(st->db));
    sqlite3_finalize(stmt);
}

void db_save_service(struct ids_state *st, const struct service_rec *svc) {
    char ips[64];
    sqlite3_stmt *stmt = NULL;
    const char *upd =
        "UPDATE services SET port=?, last_seen=? WHERE ip=? AND name=? AND stype=?;";
    const char *ins =
        "INSERT INTO services (ip, name, stype, port, last_seen) VALUES (?,?,?,?,?);";
    if (!st || !st->db || !svc)
        return;
    ip_to_str(svc->ip, ips, sizeof(ips));
    if (sqlite3_prepare_v2(st->db, upd, -1, &stmt, NULL) != SQLITE_OK)
        return;
    sqlite3_bind_int(stmt, 1, svc->port);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)svc->last_seen);
    bind_text(stmt, 3, ips);
    bind_text(stmt, 4, svc->name);
    bind_text(stmt, 5, svc->stype);
    sqlite3_step(stmt);
    if (sqlite3_changes(st->db) > 0) {
        sqlite3_finalize(stmt);
        return;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (sqlite3_prepare_v2(st->db, ins, -1, &stmt, NULL) != SQLITE_OK)
        return;
    bind_text(stmt, 1, ips);
    bind_text(stmt, 2, svc->name);
    bind_text(stmt, 3, svc->stype);
    sqlite3_bind_int(stmt, 4, svc->port);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)svc->last_seen);
    if (sqlite3_step(stmt) != SQLITE_DONE)
        fprintf(stderr, "service insert: %s\n", sqlite3_errmsg(st->db));
    sqlite3_finalize(stmt);
}

static void purge_table(struct ids_state *st, const char *table, int retain_sec,
                        int max_rows, time_t now) {
    char sql[256];
    snprintf(sql, sizeof(sql), "DELETE FROM %s WHERE ts < %lld;",
             table, (long long)(now - retain_sec));
    sqlite3_exec(st->db, sql, NULL, NULL, NULL);
    /* OFFSET max_rows-1 picks the oldest row we still keep. Fewer rows is a no-op. */
    if (max_rows > 0) {
        snprintf(sql, sizeof(sql),
                 "DELETE FROM %s WHERE id < COALESCE("
                 "(SELECT id FROM %s ORDER BY id DESC LIMIT 1 OFFSET %d), 0);",
                 table, table, max_rows - 1);
        sqlite3_exec(st->db, sql, NULL, NULL, NULL);
    }
}

void db_maintenance(struct ids_state *st, time_t now) {
    if (!st->db)
        return;
    int purge_due = (st->last_purge == 0) ||
                    (now >= st->last_purge && now - st->last_purge >= IDS_PURGE_INTERVAL_SEC);
    if (purge_due) {
        purge_table(st, "packets", st->packet_retain_sec, st->packet_max_rows, now);
        purge_table(st, "dns_queries", st->packet_retain_sec, st->dns_max_rows, now);
        char sql[160];
        snprintf(sql, sizeof(sql), "DELETE FROM flows WHERE last_seen < %lld;",
                 (long long)(now - IDS_FLOW_RETAIN_SEC));
        sqlite3_exec(st->db, sql, NULL, NULL, NULL);
        purge_table(st, "events", IDS_EVENT_RETAIN_SEC, IDS_EVENT_MAX_ROWS, now);
        st->last_purge = now;
    }
    int ckpt_due = (st->last_checkpoint == 0) ||
                   (now >= st->last_checkpoint && now - st->last_checkpoint >= IDS_CHECKPOINT_SEC);
    if (ckpt_due) {
        sqlite3_wal_checkpoint(st->db, NULL);
        st->last_checkpoint = now;
    }
}

int db_scalar(struct ids_state *st, const char *sql) {
    sqlite3_stmt *stmt = NULL;
    int val = -1;
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    if (sqlite3_step(stmt) == SQLITE_ROW)
        val = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return val;
}

void db_flush_flows(struct ids_state *st) {
    if (!st->db || !st->upd_flow || !st->ins_flow)
        return;
    sqlite3_exec(st->db, "BEGIN;", NULL, NULL, NULL);
    for (int i = 0; i < IDS_MAX_FLOWS; i++) {
        struct flow_rec *f = &st->flows[i];
        if (!f->used || !f->dirty)
            continue;
        char src[64], dst[64];
        ip_to_str(f->src, src, sizeof(src));
        ip_to_str(f->dst, dst, sizeof(dst));
        sqlite3_reset(st->upd_flow);
        sqlite3_clear_bindings(st->upd_flow);
        sqlite3_bind_int64(st->upd_flow, 1, (sqlite3_int64)f->bytes);
        sqlite3_bind_int64(st->upd_flow, 2, (sqlite3_int64)f->packets);
        sqlite3_bind_int64(st->upd_flow, 3, (sqlite3_int64)f->last_seen);
        bind_text(st->upd_flow, 4, src);
        bind_text(st->upd_flow, 5, dst);
        sqlite3_bind_int(st->upd_flow, 6, f->sport);
        sqlite3_bind_int(st->upd_flow, 7, f->dport);
        sqlite3_bind_int(st->upd_flow, 8, f->proto);
        if (sqlite3_step(st->upd_flow) != SQLITE_DONE) {
            fprintf(stderr, "flow update: %s\n", sqlite3_errmsg(st->db));
            continue;
        }
        if (sqlite3_changes(st->db) == 0) {
            sqlite3_reset(st->ins_flow);
            sqlite3_clear_bindings(st->ins_flow);
            bind_text(st->ins_flow, 1, src);
            bind_text(st->ins_flow, 2, dst);
            sqlite3_bind_int(st->ins_flow, 3, f->sport);
            sqlite3_bind_int(st->ins_flow, 4, f->dport);
            sqlite3_bind_int(st->ins_flow, 5, f->proto);
            sqlite3_bind_int64(st->ins_flow, 6, (sqlite3_int64)f->bytes);
            sqlite3_bind_int64(st->ins_flow, 7, (sqlite3_int64)f->packets);
            sqlite3_bind_int64(st->ins_flow, 8, (sqlite3_int64)f->first_seen);
            sqlite3_bind_int64(st->ins_flow, 9, (sqlite3_int64)f->last_seen);
            if (sqlite3_step(st->ins_flow) != SQLITE_DONE)
                fprintf(stderr, "flow insert: %s\n", sqlite3_errmsg(st->db));
        }
        f->dirty = 0;
    }
    sqlite3_exec(st->db, "COMMIT;", NULL, NULL, NULL);
}
