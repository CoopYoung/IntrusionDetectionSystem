#include "ids.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct ids_state *g_state;
static volatile sig_atomic_t g_stop;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
    if (!g_state)
        return;
    if (g_state->pcap)
        pcap_breakloop(g_state->pcap);
    if (g_state->mirror)
        pcap_breakloop(g_state->mirror);
}

struct cap_ctx {
    struct ids_state *st;
    int linktype;
    int broadcast;
    int flows;
};

static void on_packet(u_char *user, const struct pcap_pkthdr *hdr, const u_char *bytes) {
    struct cap_ctx *ctx = (struct cap_ctx *)user;
    if (!hdr || !bytes)
        return;
    ids_on_frame(ctx->st, ctx->linktype, bytes, hdr->caplen,
                 hdr->ts.tv_sec, (uint32_t)hdr->ts.tv_usec,
                 ctx->broadcast, ctx->flows);
}

static void refresh_drops(struct ids_state *st) {
    struct pcap_stat ps;
    uint64_t drops = 0;
    if (st->pcap && pcap_stats(st->pcap, &ps) == 0)
        drops += ps.ps_drop;
    if (st->mirror && pcap_stats(st->mirror, &ps) == 0)
        drops += ps.ps_drop;
    st->stats.drops = drops;
}

static int dispatch_if_ready(pcap_t *handle, int fd, struct pollfd *pfd, int have_pfd, struct cap_ctx *ctx) {
    int ready = 0;
    int rc;
    if (!handle)
        return 0;
    if (fd < 0)
        ready = 1;
    else if (have_pfd && (pfd->revents & (POLLIN | POLLERR | POLLHUP)))
        ready = 1;
    if (!ready)
        return 0;
    rc = pcap_dispatch(handle, 64, on_packet, (u_char *)ctx);
    if (rc == PCAP_ERROR_BREAK)
        return 0;
    if (rc < 0) {
        fprintf(stderr, "pcap: %s\n", pcap_geterr(handle));
        return -1;
    }
    return 0;
}

static void copy_opt(char *dst, size_t n, const char *src) {
    snprintf(dst, n, "%s", src ? src : "");
}

int cmd_run(int argc, char **argv) {
    struct ids_state *st = ids_state_new();
    char err[PCAP_ERRBUF_SIZE];
    int opt;
    const char *bcast_filter =
        "arp or (udp port 67 or udp port 68 or udp port 5353 or udp port 1900 or "
        "udp port 5355 or udp port 137) or (icmp6 and ip6[40] == 134)";
    const char *flow_filter = "ip";
    const char *both_filter = "arp or ip or ip6";
    struct cap_ctx primary, secondary;
    if (!st)
        return 1;
    optind = 1;
    while ((opt = getopt(argc, argv, "i:m:d:t:g:G:b:p:T:w:r:N:D:B:h")) != -1) {
        switch (opt) {
        case 'i': copy_opt(st->iface, sizeof(st->iface), optarg); break;
        case 'm': copy_opt(st->mirror_iface, sizeof(st->mirror_iface), optarg); break;
        case 'd': copy_opt(st->dbpath, sizeof(st->dbpath), optarg); break;
        case 't':
            st->learn_sec = atoi(optarg);
            if (st->learn_sec < 0)
                st->learn_sec = 0;
            break;
        case 'g':
            if (!parse_mac(optarg, st->gateway_mac)) {
                fprintf(stderr, "Invalid MAC: %s\n", optarg);
                ids_state_free(st);
                return 1;
            }
            st->have_gateway_mac = 1;
            break;
        case 'G':
            if (!parse_ip(optarg, &st->gateway_ip)) {
                fprintf(stderr, "Invalid gateway IP: %s\n", optarg);
                ids_state_free(st);
                return 1;
            }
            break;
        case 'b': copy_opt(st->bind_addr, sizeof(st->bind_addr), optarg); break;
        case 'p': st->http_port = atoi(optarg); break;
        case 'T': copy_opt(st->token, sizeof(st->token), optarg); break;
        case 'w': copy_opt(st->dashboard_dir, sizeof(st->dashboard_dir), optarg); break;
        case 'r': copy_opt(st->ring_dir, sizeof(st->ring_dir), optarg); break;
        case 'N':
            if (notify_set_url(st, optarg) != 0) {
                fprintf(stderr, "Invalid notify URL (use http://host:port/path): %s\n", optarg);
                ids_state_free(st);
                return 1;
            }
            break;
        case 'D':
            if (!parse_ip(optarg, &st->dark_ip) || !ip_is_host(st->dark_ip)) {
                fprintf(stderr, "Invalid dark address: %s\n", optarg);
                ids_state_free(st);
                return 1;
            }
            st->have_dark = 1;
            break;
        case 'B':
            if (badname_load(st, optarg) != 0) {
                ids_state_free(st);
                return 1;
            }
            break;
        default:
            ids_usage(argv[0]);
            ids_state_free(st);
            return 1;
        }
    }

    if (db_open(st) != 0 || db_load_devices(st) != 0) {
        ids_state_free(st);
        return 1;
    }
    ring_init(st);

    st->single_mirror = st->mirror_iface[0] && strcmp(st->iface, st->mirror_iface) == 0;
    if (st->single_mirror || !st->mirror_iface[0]) {
        const char *filter = st->single_mirror ? both_filter : bcast_filter;
        st->pcap = capture_open(st->iface, filter, &st->linktype, err, sizeof(err));
        if (!st->pcap) {
            fprintf(stderr, "pcap_open_live(%s): %s\n", st->iface, err);
            ids_state_free(st);
            return 1;
        }
        st->pcap_fd = pcap_get_selectable_fd(st->pcap);
    } else {
        st->pcap = capture_open(st->iface, bcast_filter, &st->linktype, err, sizeof(err));
        if (!st->pcap) {
            fprintf(stderr, "pcap_open_live(%s): %s\n", st->iface, err);
            ids_state_free(st);
            return 1;
        }
        st->pcap_fd = pcap_get_selectable_fd(st->pcap);
        st->mirror = capture_open(st->mirror_iface, flow_filter, &st->mirror_linktype, err, sizeof(err));
        if (!st->mirror) {
            fprintf(stderr, "pcap_open_live(%s): %s\n", st->mirror_iface, err);
            ids_state_free(st);
            return 1;
        }
        st->mirror_fd = pcap_get_selectable_fd(st->mirror);
    }

    if (http_listen(st) != 0)
        fprintf(stderr, "continuing without HTTP\n");

    st->stats.start = time(NULL);
    st->last_purge = st->stats.start;
    st->last_checkpoint = st->stats.start;
    st->last_flow_flush = st->stats.start;
    st->last_heartbeat = st->stats.start;
    st->running = 1;
    g_state = st;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    fprintf(stderr, "idsd listening on %s, db=%s, learning=%s, http=%s:%d\n",
            st->iface, st->dbpath,
            st->had_baseline ? "skipped (baseline loaded)" : (st->learn_sec > 0 ? "open" : "off"),
            st->http_port > 0 ? st->bind_addr : "off",
            st->http_port > 0 ? st->http_port : 0);
    if (!st->had_baseline && st->learn_sec > 0)
        fprintf(stderr, "baseline window %d s\n", st->learn_sec);
    if (st->had_baseline)
        fprintf(stderr, "loaded %d device%s\n", st->ndevices, st->ndevices == 1 ? "" : "s");
    if (st->have_gateway_mac) {
        char mac[18];
        mac_to_str(st->gateway_mac, mac, sizeof(mac));
        fprintf(stderr, "gateway MAC %s\n", mac);
    }
    if (st->gateway_ip) {
        char ip[64];
        ip_to_str(st->gateway_ip, ip, sizeof(ip));
        fprintf(stderr, "gateway IP %s\n", ip);
    }
    if (st->mirror_iface[0])
        fprintf(stderr, "mirror interface %s\n", st->mirror_iface);
    if (read_iface_mac(st->iface, st->host_mac) == 0)
        st->have_host_mac = 1;
    if (st->notify_on)
        fprintf(stderr, "notify http://%s:%d%s\n", st->notify_host, st->notify_port, st->notify_path);
    fprintf(stderr,
            "WiFi client mode sees broadcasts and this host's traffic. "
            "Other devices' TCP and UDP need a mirror or inline port (-m).\n");

    memset(&primary, 0, sizeof(primary));
    memset(&secondary, 0, sizeof(secondary));
    primary.st = st;
    primary.linktype = st->linktype;
    primary.broadcast = 1;
    primary.flows = st->single_mirror ? 1 : 0;
    secondary.st = st;
    secondary.linktype = st->mirror_linktype;
    secondary.broadcast = 0;
    secondary.flows = 1;

    while (!g_stop) {
        struct pollfd pfds[3];
        int np = 0;
        int ix_pcap = -1, ix_mirror = -1, ix_http = -1;
        time_t now;
        if (st->pcap_fd >= 0) {
            pfds[np].fd = st->pcap_fd;
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            ix_pcap = np++;
        }
        if (st->mirror_fd >= 0) {
            pfds[np].fd = st->mirror_fd;
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            ix_mirror = np++;
        }
        if (st->http_fd >= 0) {
            pfds[np].fd = st->http_fd;
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            ix_http = np++;
        }
        if (poll(pfds, (nfds_t)np, 1000) < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "poll: %s\n", strerror(errno));
            break;
        }
        if (dispatch_if_ready(st->pcap, st->pcap_fd,
                              ix_pcap >= 0 ? &pfds[ix_pcap] : NULL,
                              ix_pcap >= 0, &primary) != 0)
            break;
        if (dispatch_if_ready(st->mirror, st->mirror_fd,
                              ix_mirror >= 0 ? &pfds[ix_mirror] : NULL,
                              ix_mirror >= 0, &secondary) != 0)
            break;
        if (ix_http >= 0 && (pfds[ix_http].revents & (POLLIN | POLLERR | POLLHUP)))
            http_accept(st);

        now = time(NULL);
        db_maintenance(st, now);
        if (st->last_flow_flush == 0 || now - st->last_flow_flush >= IDS_FLOW_FLUSH_SEC) {
            db_flush_flows(st);
            st->last_flow_flush = now;
        }
        refresh_drops(st);
        presence_tick(st, now);
        notify_drain(st);
        if (now - st->last_heartbeat >= IDS_HEARTBEAT_SEC) {
            int total = 0, online = 0;
            uint64_t alerts = 0;
            inventory_counts(st, now, &total, &online);
            for (int i = 0; i < ALERT_TYPE_COUNT; i++)
                alerts += st->stats.alerts[i];
            fprintf(stderr, "idsd: up=%llds packets=%llu devices=%d online=%d alerts=%llu drops=%llu gateway=%s\n",
                    (long long)(now - st->stats.start),
                    (unsigned long long)st->stats.packets,
                    total, online,
                    (unsigned long long)alerts,
                    (unsigned long long)st->stats.drops,
                    !st->gateway_ip ? "unset" : (st->gateway_down ? "down" : "up"));
            st->last_heartbeat = now;
        }
    }

    inventory_flush(st);
    db_flush_flows(st);
    fprintf(stderr, "Stopped.\n");
    g_state = NULL;
    ids_state_free(st);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && argv[1][0] != '-') {
        if (strcmp(argv[1], "devices") == 0)
            return cmd_devices(argc - 1, argv + 1);
        if (strcmp(argv[1], "watch") == 0)
            return cmd_watch(argc - 1, argv + 1, 1);
        if (strcmp(argv[1], "unwatch") == 0)
            return cmd_watch(argc - 1, argv + 1, 0);
        ids_usage(argv[0]);
        return 1;
    }
    return cmd_run(argc, argv);
}
