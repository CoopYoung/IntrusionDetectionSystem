#include "ids.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static const char *status_text(int code) {
    switch (code) {
    case 200: return "OK";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 500: return "Internal Server Error";
    default: return "Error";
    }
}

static int respond(struct buf *resp, int code, const char *ctype, const void *body, size_t body_len) {
    buf_clear(resp);
    if (buf_printf(resp,
                   "HTTP/1.1 %d %s\r\n"
                   "Content-Type: %s\r\n"
                   "Content-Length: %zu\r\n"
                   "Connection: close\r\n"
                   "Cache-Control: no-store\r\n"
                   "Server: idsd\r\n"
                   "\r\n",
                   code, status_text(code), ctype, body_len) != 0)
        return -1;
    if (body_len && buf_append(resp, body, body_len) != 0)
        return -1;
    return 0;
}

static int header_value(const char *req, const char *name, char *out, size_t out_len) {
    size_t nlen = strlen(name);
    const char *p = req;
    out[0] = '\0';
    while ((p = strchr(p, '\n')) != NULL) {
        p++;
        if (strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            size_t i = 0;
            p += nlen + 1;
            while (*p == ' ' || *p == '\t')
                p++;
            while (*p && *p != '\r' && *p != '\n' && i + 1 < out_len)
                out[i++] = *p++;
            out[i] = '\0';
            return 1;
        }
    }
    return 0;
}

static int authorized(const struct ids_state *st, const char *req) {
    char val[160];
    if (!st->token[0])
        return 1;
    if (header_value(req, "X-Ids-Token", val, sizeof(val)) && strcmp(val, st->token) == 0)
        return 1;
    if (header_value(req, "Authorization", val, sizeof(val)) &&
        strncmp(val, "Bearer ", 7) == 0 && strcmp(val + 7, st->token) == 0)
        return 1;
    return 0;
}

static int query_int(const char *query, const char *key, int fallback, int lo, int hi) {
    size_t klen;
    const char *p;
    if (!query)
        return fallback;
    klen = strlen(key);
    p = query;
    while (*p) {
        if ((p == query || p[-1] == '&') && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            int v = atoi(p + klen + 1);
            if (v < lo)
                v = lo;
            if (v > hi)
                v = hi;
            return v;
        }
        p++;
    }
    return fallback;
}

static void query_text(const char *query, const char *key, char *out, size_t out_len) {
    size_t klen;
    const char *p;
    size_t i = 0;
    if (out_len)
        out[0] = '\0';
    if (!query || !key || !out || out_len == 0)
        return;
    klen = strlen(key);
    p = query;
    while (*p) {
        if ((p == query || p[-1] == '&') && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            p += klen + 1;
            while (*p && *p != '&' && i + 1 < out_len)
                out[i++] = *p++;
            out[i] = '\0';
            return;
        }
        p++;
    }
}

static int append_services(struct buf *b, const struct ids_state *st, uint32_t ip) {
    int first = 1;
    if (buf_append(b, ",\"services\":[", 13) != 0)
        return -1;
    for (int i = 0; i < IDS_MAX_SERVICES; i++) {
        const struct service_rec *s = &st->services[i];
        if (!s->used || s->ip != ip)
            continue;
        if (!first && buf_append(b, ",", 1) != 0)
            return -1;
        first = 0;
        if (buf_printf(b, "{\"name\":") != 0 ||
            json_escape_append(b, s->name) != 0 ||
            buf_printf(b, ",\"type\":") != 0 ||
            json_escape_append(b, s->stype) != 0 ||
            buf_printf(b, ",\"port\":%u}", (unsigned)s->port) != 0)
            return -1;
    }
    return buf_append(b, "]", 1);
}

static int path_ok(const char *path) {
    if (!path || path[0] != '/')
        return 0;
    if (strstr(path, ".."))
        return 0;
    for (const char *s = path; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (!(isalnum(c) || c == '/' || c == '.' || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

static const char *content_type(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot)
        return "application/octet-stream";
    if (strcmp(dot, ".html") == 0)
        return "text/html; charset=utf-8";
    if (strcmp(dot, ".css") == 0)
        return "text/css; charset=utf-8";
    if (strcmp(dot, ".js") == 0)
        return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".json") == 0)
        return "application/json";
    return "application/octet-stream";
}

static int append_json_device(struct buf *b, const struct ids_state *st, const struct device *d,
                               time_t now, int first) {
    char ip[64], mac[18], trusted[18];
    ip_to_str(d->ip, ip, sizeof(ip));
    if (d->have_mac)
        mac_to_str(d->mac, mac, sizeof(mac));
    else
        mac[0] = '\0';
    if (d->have_trusted)
        mac_to_str(d->trusted_mac, trusted, sizeof(trusted));
    else
        trusted[0] = '\0';
    if (!first && buf_append(b, ",", 1) != 0)
        return -1;
    if (buf_printf(b, "{\"ip\":") != 0)
        return -1;
    if (json_escape_append(b, ip) != 0)
        return -1;
    if (buf_printf(b, ",\"mac\":") != 0)
        return -1;
    if (json_escape_append(b, mac) != 0)
        return -1;
    if (buf_printf(b, ",\"trusted_mac\":") != 0)
        return -1;
    if (json_escape_append(b, trusted) != 0)
        return -1;
    if (buf_printf(b, ",\"hostname\":") != 0)
        return -1;
    if (json_escape_append(b, d->hostname) != 0)
        return -1;
    if (buf_printf(b, ",\"vendor\":") != 0)
        return -1;
    if (json_escape_append(b, d->vendor) != 0)
        return -1;
    if (buf_printf(b,
                   ",\"first_seen\":%lld,\"last_seen\":%lld,\"online\":%s,\"watched\":%s",
                   (long long)d->first_seen, (long long)d->last_seen,
                   (now >= d->last_seen && now - d->last_seen < IDS_STALE_SEC) ? "true" : "false",
                   d->watched ? "true" : "false") != 0)
        return -1;
    if (append_services(b, st, d->ip) != 0)
        return -1;
    return buf_append(b, "}", 1);
}

static int write_devices(const struct ids_state *st, struct buf *b) {
    time_t now = time(NULL);
    if (buf_append(b, "{\"devices\":[", 12) != 0)
        return -1;
    for (int i = 0, n = 0; i < st->ndevices; i++) {
        if (!st->devices[i].used)
            continue;
        if (append_json_device(b, st, &st->devices[i], now, n == 0) != 0)
            return -1;
        n++;
    }
    return buf_append(b, "]}", 2);
}

static int write_summary(const struct ids_state *st, struct buf *b) {
    time_t now = time(NULL);
    int total = 0, online = 0, flows = 0;
    uint64_t alerts = 0;
    inventory_counts(st, now, &total, &online);
    for (int i = 0; i < IDS_MAX_FLOWS; i++) {
        if (st->flows[i].used)
            flows++;
    }
    for (int i = 0; i < ALERT_TYPE_COUNT; i++)
        alerts += st->stats.alerts[i];
    if (buf_printf(b,
                   "{\"ok\":true,\"learning\":%s,\"uptime_sec\":%lld,"
                   "\"iface\":",
                   ids_in_learning(st, now) ? "true" : "false",
                   (long long)(now >= st->stats.start ? now - st->stats.start : 0)) != 0)
        return -1;
    if (json_escape_append(b, st->iface) != 0)
        return -1;
    if (buf_printf(b, ",\"mirror_iface\":") != 0)
        return -1;
    if (json_escape_append(b, st->mirror_iface) != 0)
        return -1;
    if (buf_printf(b,
                   ",\"packets\":%llu,\"arp_packets\":%llu,\"dhcp_packets\":%llu,"
                   "\"drops\":%llu,\"devices\":%d,\"devices_online\":%d,\"flows\":%d,"
                   "\"gateway_up\":%s,\"notify_failures\":%llu,"
                   "\"alerts_total\":%llu,\"alerts\":{",
                   (unsigned long long)st->stats.packets,
                   (unsigned long long)st->stats.arp_packets,
                   (unsigned long long)st->stats.dhcp_packets,
                   (unsigned long long)st->stats.drops,
                   total, online, flows,
                   st->gateway_ip ? (st->gateway_down ? "false" : "true") : "null",
                   (unsigned long long)st->notify_failures,
                   (unsigned long long)alerts) != 0)
        return -1;
    for (int i = 0; i < ALERT_TYPE_COUNT; i++) {
        if (buf_printf(b, "%s\"%s\":%llu",
                       i ? "," : "",
                       alert_type_name(i),
                       (unsigned long long)st->stats.alerts[i]) != 0)
            return -1;
    }
    return buf_append(b, "}}", 2);
}

static int write_health(const struct ids_state *st, struct buf *b) {
    time_t now = time(NULL);
    if (buf_printf(b, "{\"ok\":true,\"uptime_sec\":%lld,\"iface\":",
                   (long long)(now >= st->stats.start ? now - st->stats.start : 0)) != 0)
        return -1;
    if (json_escape_append(b, st->iface) != 0)
        return -1;
    if (buf_printf(b, ",\"db\":") != 0)
        return -1;
    if (json_escape_append(b, st->dbpath) != 0)
        return -1;
    return buf_append(b, "}", 1);
}

static int write_alerts(struct ids_state *st, int limit, struct buf *b) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    int n = 0;
    if (buf_append(b, "{\"alerts\":[", 11) != 0)
        return -1;
    if (!st->db)
        return buf_append(b, "]}", 2);
    const char *sql = "SELECT ts, type, message FROM alerts ORDER BY id DESC LIMIT ?;";
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(stmt, 1, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *type = (const char *)sqlite3_column_text(stmt, 1);
        const char *message = (const char *)sqlite3_column_text(stmt, 2);
        time_t ts = (time_t)sqlite3_column_int64(stmt, 0);
        if (n && buf_append(b, ",", 1) != 0) {
            sqlite3_finalize(stmt);
            return -1;
        }
        if (buf_printf(b, "{\"ts\":%lld,\"type\":", (long long)ts) != 0 ||
            json_escape_append(b, type ? type : "") != 0 ||
            buf_printf(b, ",\"message\":") != 0 ||
            json_escape_append(b, message ? message : "") != 0 ||
            buf_append(b, "}", 1) != 0) {
            sqlite3_finalize(stmt);
            return -1;
        }
        n++;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW)
        return -1;
    return buf_append(b, "]}", 2);
}

static int write_history(struct ids_state *st, int limit, struct buf *b) {
    sqlite3_stmt *stmt = NULL;
    int rc;
    int n = 0;
    const char *sql = "SELECT ts, ip, kind, message FROM events ORDER BY id DESC LIMIT ?;";
    if (buf_append(b, "{\"events\":[", 11) != 0)
        return -1;
    if (!st->db)
        return buf_append(b, "]}", 2);
    if (sqlite3_prepare_v2(st->db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    sqlite3_bind_int(stmt, 1, limit);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        const char *ip = (const char *)sqlite3_column_text(stmt, 1);
        const char *kind = (const char *)sqlite3_column_text(stmt, 2);
        const char *message = (const char *)sqlite3_column_text(stmt, 3);
        time_t ts = (time_t)sqlite3_column_int64(stmt, 0);
        if (n && buf_append(b, ",", 1) != 0) {
            sqlite3_finalize(stmt);
            return -1;
        }
        if (buf_printf(b, "{\"ts\":%lld,\"ip\":", (long long)ts) != 0 ||
            json_escape_append(b, ip ? ip : "") != 0 ||
            buf_printf(b, ",\"kind\":") != 0 ||
            json_escape_append(b, kind ? kind : "") != 0 ||
            buf_printf(b, ",\"message\":") != 0 ||
            json_escape_append(b, message ? message : "") != 0 ||
            buf_append(b, "}", 1) != 0) {
            sqlite3_finalize(stmt);
            return -1;
        }
        n++;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW)
        return -1;
    return buf_append(b, "]}", 2);
}

static int prom_quote(struct buf *b, const char *s) {
    if (buf_append(b, "\"", 1) != 0)
        return -1;
    if (!s)
        s = "";
    for (; *s; s++) {
        if (*s == '\\' || *s == '"' || *s == '\n') {
            char esc[2];
            esc[0] = '\\';
            esc[1] = (*s == '\n') ? 'n' : *s;
            if (buf_append(b, esc, 2) != 0)
                return -1;
        } else if (buf_append(b, s, 1) != 0) {
            return -1;
        }
    }
    return buf_append(b, "\"", 1);
}

int metrics_format(const struct ids_state *st, struct buf *b) {
    time_t now = time(NULL);
    int total = 0, online = 0;
    inventory_counts(st, now, &total, &online);
    if (buf_printf(b,
                   "# HELP ids_up 1 if the capture process is running.\n"
                   "# TYPE ids_up gauge\n"
                   "ids_up 1\n"
                   "# HELP ids_devices Devices in the inventory.\n"
                   "# TYPE ids_devices gauge\n"
                   "ids_devices %d\n"
                   "# HELP ids_devices_online Devices seen inside the stale window.\n"
                   "# TYPE ids_devices_online gauge\n"
                   "ids_devices_online %d\n"
                   "# HELP ids_packets_total Frames observed.\n"
                   "# TYPE ids_packets_total counter\n"
                   "ids_packets_total %llu\n"
                   "# HELP ids_pcap_drops_total Packets dropped by the capture buffer.\n"
                   "# TYPE ids_pcap_drops_total counter\n"
                   "ids_pcap_drops_total %llu\n"
                   "# HELP ids_learning 1 while the empty-database baseline window is open.\n"
                   "# TYPE ids_learning gauge\n"
                   "ids_learning %d\n"
                   "# HELP ids_alerts_total Alerts emitted by type.\n"
                   "# TYPE ids_alerts_total counter\n",
                   total, online,
                   (unsigned long long)st->stats.packets,
                   (unsigned long long)st->stats.drops,
                   ids_in_learning(st, now) ? 1 : 0) != 0)
        return -1;
    for (int i = 0; i < ALERT_TYPE_COUNT; i++) {
        if (buf_printf(b, "ids_alerts_total{type=\"%s\"} %llu\n",
                       alert_type_name(i),
                       (unsigned long long)st->stats.alerts[i]) != 0)
            return -1;
    }
    if (st->gateway_ip) {
        if (buf_printf(b,
                       "# HELP ids_gateway_up 1 when the gateway is answering ARP.\n"
                       "# TYPE ids_gateway_up gauge\n"
                       "ids_gateway_up %d\n",
                       st->gateway_down ? 0 : 1) != 0)
            return -1;
    }
    if (buf_printf(b,
                   "# HELP ids_device_up 1 while a watched device has not gone quiet.\n"
                   "# TYPE ids_device_up gauge\n"
                   "# HELP ids_notify_failures_total Alert posts that were not delivered.\n"
                   "# TYPE ids_notify_failures_total counter\n"
                   "ids_notify_failures_total %llu\n",
                   (unsigned long long)st->notify_failures) != 0)
        return -1;
    for (int i = 0; i < st->ndevices; i++) {
        const struct device *d = &st->devices[i];
        char ip[64];
        if (!d->used || !d->watched)
            continue;
        ip_to_str(d->ip, ip, sizeof(ip));
        if (buf_append(b, "ids_device_up{ip=", 17) != 0 ||
            prom_quote(b, ip) != 0 ||
            buf_append(b, ",name=", 6) != 0 ||
            prom_quote(b, d->hostname) != 0 ||
            buf_printf(b, "} %d\n", d->offline_alerted ? 0 : 1) != 0)
            return -1;
    }
    return 0;
}

static int serve_static(const struct ids_state *st, const char *url, struct buf *body, const char **ctype) {
    char rel[512];
    char path[1100];
    FILE *f;
    if (!st->dashboard_dir[0] || !path_ok(url))
        return 404;
    if (strcmp(url, "/") == 0)
        snprintf(rel, sizeof(rel), "/index.html");
    else
        snprintf(rel, sizeof(rel), "%s", url);
    if (!path_ok(rel))
        return 404;
    if (snprintf(path, sizeof(path), "%s%s", st->dashboard_dir, rel) >= (int)sizeof(path))
        return 404;
    f = fopen(path, "rb");
    if (!f)
        return 404;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 500;
    }
    long sz = ftell(f);
    if (sz < 0 || sz > 1024 * 1024) {
        fclose(f);
        return 500;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 500;
    }
    if (buf_reserve(body, body->len + (size_t)sz + 1) != 0) {
        fclose(f);
        return 500;
    }
    if (sz > 0 && fread(body->data + body->len, 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f);
        return 500;
    }
    fclose(f);
    body->len += (size_t)sz;
    body->data[body->len] = '\0';
    *ctype = content_type(rel);
    return 200;
}

int http_process(struct ids_state *st, const char *req, struct buf *resp) {
    char method[8], target[512], path[512];
    char *query = NULL;
    struct buf body;
    const char *ctype = "application/json";
    int code = 200;
    int api;
    if (!req || buf_init(&body, 1024) != 0)
        return -1;
    if (sscanf(req, "%7s %511s", method, target) != 2) {
        respond(resp, 400, "text/plain", "bad request\n", 12);
        buf_free(&body);
        return 0;
    }
    snprintf(path, sizeof(path), "%s", target);
    query = strchr(path, '?');
    if (query) {
        *query = '\0';
        query++;
    }
    if (strcmp(method, "GET") != 0 &&
        !(strcmp(method, "POST") == 0 && strcmp(path, "/api/devices/watch") == 0)) {
        respond(resp, 405, "text/plain", "method\n", 7);
        buf_free(&body);
        return 0;
    }
    api = strncmp(path, "/api/", 5) == 0 || strcmp(path, "/metrics") == 0;
    if (strcmp(method, "POST") == 0 && !st->token[0]) {
        respond(resp, 401, "text/plain", "unauthorized\n", 13);
        buf_free(&body);
        return 0;
    }
    if (api && !authorized(st, req)) {
        respond(resp, 401, "text/plain", "unauthorized\n", 13);
        buf_free(&body);
        return 0;
    }
    if (strcmp(path, "/api/health") == 0) {
        if (write_health(st, &body) != 0)
            code = 500;
    } else if (strcmp(path, "/api/summary") == 0) {
        if (write_summary(st, &body) != 0)
            code = 500;
    } else if (strcmp(path, "/api/devices") == 0) {
        if (write_devices(st, &body) != 0)
            code = 500;
    } else if (strcmp(path, "/api/history") == 0) {
        int limit = query_int(query, "limit", 50, 1, 200);
        if (write_history(st, limit, &body) != 0)
            code = 500;
    } else if (strcmp(path, "/api/devices/watch") == 0) {
        char ip_s[64];
        uint32_t ip = 0;
        int watched = query_int(query, "watched", 1, 0, 1);
        query_text(query, "ip", ip_s, sizeof(ip_s));
        if (!parse_ip(ip_s, &ip) || inventory_set_watched(st, ip, watched) != 0) {
            code = 404;
        } else if (buf_printf(&body, "{\"ok\":true,\"watched\":%s}", watched ? "true" : "false") != 0) {
            code = 500;
        }
    } else if (strcmp(path, "/api/alerts") == 0) {
        int limit = query_int(query, "limit", 50, 1, 200);
        if (write_alerts(st, limit, &body) != 0)
            code = 500;
    } else if (strcmp(path, "/metrics") == 0) {
        ctype = "text/plain; version=0.0.4; charset=utf-8";
        if (metrics_format(st, &body) != 0)
            code = 500;
    } else {
        code = serve_static(st, path, &body, &ctype);
    }
    if (code != 200)
        respond(resp, code, "text/plain", status_text(code), strlen(status_text(code)));
    else if (respond(resp, 200, ctype, body.data, body.len) != 0) {
        buf_free(&body);
        return -1;
    }
    buf_free(&body);
    return 0;
}

int http_listen(struct ids_state *st) {
    struct sockaddr_in addr;
    int fd, on = 1, flags;
    if (st->http_port <= 0)
        return 0;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "http socket: %s\n", strerror(errno));
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)st->http_port);
    if (inet_pton(AF_INET, st->bind_addr[0] ? st->bind_addr : "0.0.0.0", &addr.sin_addr) != 1) {
        fprintf(stderr, "http bind address %s is not IPv4\n", st->bind_addr);
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        fprintf(stderr, "http listen %s:%d: %s\n", st->bind_addr, st->http_port, strerror(errno));
        close(fd);
        return -1;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    st->http_fd = fd;
    fprintf(stderr, "http %s:%d dashboard %s\n", st->bind_addr, st->http_port, st->dashboard_dir);
    return 0;
}

void http_close(struct ids_state *st) {
    if (st->http_fd >= 0) {
        close(st->http_fd);
        st->http_fd = -1;
    }
}

static int read_request(int fd, char *buf, size_t cap) {
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t n = recv(fd, buf + got, cap - 1 - got, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        got += (size_t)n;
        buf[got] = '\0';
        if (strstr(buf, "\r\n\r\n"))
            return 0;
    }
    buf[got] = '\0';
    return got > 0 && strstr(buf, "\r\n\r\n") ? 0 : -1;
}

void http_accept(struct ids_state *st) {
    if (st->http_fd < 0)
        return;
    for (int n = 0; n < 8; n++) {
        int fd = accept(st->http_fd, NULL, NULL);
        char req[8192];
        struct buf resp;
        struct timeval tv;
        if (fd < 0)
            break;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (read_request(fd, req, sizeof(req)) == 0 && buf_init(&resp, 2048) == 0) {
            if (http_process(st, req, &resp) == 0) {
                size_t off = 0;
                while (off < resp.len) {
                    ssize_t w = send(fd, resp.data + off, resp.len - off, MSG_NOSIGNAL);
                    if (w < 0) {
                        if (errno == EINTR)
                            continue;
                        break;
                    }
                    off += (size_t)w;
                }
            }
            buf_free(&resp);
        }
        close(fd);
    }
}
