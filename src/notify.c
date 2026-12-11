#include "ids.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>

int notify_set_url(struct ids_state *st, const char *url) {
    const char *p, *slash, *colon;
    size_t host_len;
    int port = 80;
    if (!st || !url || strncmp(url, "http://", 7) != 0)
        return -1;
    p = url + 7;
    if (!*p || *p == '/' || *p == ':')
        return -1;
    slash = strchr(p, '/');
    colon = strchr(p, ':');
    if (colon && (!slash || colon < slash)) {
        host_len = (size_t)(colon - p);
        port = atoi(colon + 1);
        if (port <= 0 || port > 65535)
            return -1;
    } else {
        host_len = slash ? (size_t)(slash - p) : strlen(p);
    }
    if (host_len == 0 || host_len >= sizeof(st->notify_host))
        return -1;
    memcpy(st->notify_host, p, host_len);
    st->notify_host[host_len] = '\0';
    if (slash && slash[1]) {
        snprintf(st->notify_path, sizeof(st->notify_path), "%s", slash);
    } else if (slash) {
        snprintf(st->notify_path, sizeof(st->notify_path), "/");
    } else {
        snprintf(st->notify_path, sizeof(st->notify_path), "/");
    }
    st->notify_port = port;
    st->notify_on = 1;
    return 0;
}

static void notify_fail(struct ids_state *st, const char *why) {
    st->notify_failures++;
    if (st->notify_fail_logged)
        return;
    fprintf(stderr, "notify: %s\n", why);
    st->notify_fail_logged = 1;
}

void notify_enqueue(struct ids_state *st, const char *type, const char *message, time_t ts) {
    struct notify_job *job;
    int idx;
    if (!st || !st->notify_on)
        return;
    if (st->notify_count >= IDS_NOTIFY_QUEUE) {
        notify_fail(st, "queue full");
        return;
    }
    idx = (st->notify_head + st->notify_count) % IDS_NOTIFY_QUEUE;
    job = &st->notify_q[idx];
    memset(job, 0, sizeof(*job));
    job->used = 1;
    job->ts = ts;
    snprintf(job->type, sizeof(job->type), "%.31s", type ? type : "");
    snprintf(job->message, sizeof(job->message), "%.191s", message ? message : "");
    st->notify_count++;
}

static int send_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int post_job(struct ids_state *st, const struct notify_job *job) {
    char port[8];
    char json[512];
    char req[1024];
    struct buf body;
    struct addrinfo hints, *res = NULL;
    int fd = -1;
    int rc = -1;
    struct pollfd pfd;
    if (buf_init(&body, 256) != 0)
        return -1;
    if (buf_append(&body, "{\"type\":", 8) != 0 ||
        json_escape_append(&body, job->type) != 0 ||
        buf_append(&body, ",\"message\":", 11) != 0 ||
        json_escape_append(&body, job->message) != 0 ||
        buf_printf(&body, ",\"ts\":%lld}", (long long)job->ts) != 0) {
        buf_free(&body);
        return -1;
    }
    if (body.len >= sizeof(json)) {
        buf_free(&body);
        return -1;
    }
    memcpy(json, body.data, body.len + 1);
    buf_free(&body);

    snprintf(req, sizeof(req),
             "POST %s HTTP/1.0\r\n"
             "Host: %s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n"
             "\r\n"
             "%s",
             st->notify_path, st->notify_host, strlen(json), json);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port, sizeof(port), "%d", st->notify_port);
    if (getaddrinfo(st->notify_host, port, &hints, &res) != 0 || !res)
        return -1;
    fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    {
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0 && errno != EINPROGRESS) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    pfd.fd = fd;
    pfd.events = POLLOUT;
    if (poll(&pfd, 1, 1000) <= 0) {
        close(fd);
        return -1;
    }
    {
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    if (send_all(fd, req, strlen(req)) != 0) {
        close(fd);
        return -1;
    }
    pfd.events = POLLIN;
    if (poll(&pfd, 1, 1000) > 0) {
        char resp[256];
        ssize_t n = recv(fd, resp, sizeof(resp) - 1, 0);
        if (n > 0) {
            resp[n] = '\0';
            if (strstr(resp, " 200 ") || strstr(resp, " 204 ") || strstr(resp, " 201 "))
                rc = 0;
        }
    }
    close(fd);
    return rc;
}

void notify_drain(struct ids_state *st) {
    struct notify_job job;
    if (!st || !st->notify_on || st->notify_count <= 0)
        return;
    job = st->notify_q[st->notify_head];
    st->notify_head = (st->notify_head + 1) % IDS_NOTIFY_QUEUE;
    st->notify_count--;
    if (post_job(st, &job) != 0)
        notify_fail(st, "delivery failed");
}
