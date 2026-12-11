#include "ids.h"

#include <stdio.h>
#include <string.h>

static const char *dhcp_type_name(unsigned t) {
    switch (t) {
    case 1: return "DHCP-DISCOVER";
    case 2: return "DHCP-OFFER";
    case 3: return "DHCP-REQUEST";
    case 4: return "DHCP-DECLINE";
    case 5: return "DHCP-ACK";
    case 6: return "DHCP-NAK";
    case 7: return "DHCP-RELEASE";
    case 8: return "DHCP-INFORM";
    default: return "DHCP";
    }
}

int dhcp_parse(const uint8_t *p, size_t len, struct dhcp_msg *out) {
    if (!p || !out || len < 240)
        return -1;
    memset(out, 0, sizeof(*out));
    /* BOOTP fixed header, then the DHCP magic cookie. */
    if (p[236] != 0x63 || p[237] != 0x82 || p[238] != 0x53 || p[239] != 0x63)
        return -1;
    memcpy(&out->ciaddr, p + 12, 4);
    memcpy(&out->yiaddr, p + 16, 4);
    memcpy(&out->siaddr, p + 20, 4);
    memcpy(out->chaddr, p + 28, 6);

    size_t i = 240;
    while (i < len) {
        uint8_t code = p[i++];
        if (code == 0)
            continue;
        if (code == 255)
            break;
        if (i >= len)
            break;
        uint8_t opt_len = p[i++];
        if (i + opt_len > len)
            break;
        const uint8_t *v = p + i;
        if (code == 53 && opt_len >= 1)
            out->msg_type = v[0];
        else if (code == 50 && opt_len == 4) {
            memcpy(&out->requested_ip, v, 4);
            out->have_requested = 1;
        } else if (code == 54 && opt_len == 4) {
            memcpy(&out->server_id, v, 4);
            out->have_server_id = 1;
        } else if (code == 252 && opt_len > 0) {
            size_t n = opt_len < sizeof(out->wpad) - 1 ? opt_len : sizeof(out->wpad) - 1;
            memcpy(out->wpad, v, n);
            out->wpad[n] = '\0';
        } else if (code == 12 && opt_len > 0) {
            char tmp[64];
            size_t n = opt_len < sizeof(tmp) - 1 ? opt_len : sizeof(tmp) - 1;
            memcpy(tmp, v, n);
            tmp[n] = '\0';
            ids_copy_name(out->hostname, sizeof(out->hostname), tmp);
        }
        i += opt_len;
    }
    if (out->msg_type == 0)
        return -1;
    return 0;
}

static void note_server(struct ids_state *st, const uint8_t *mac, uint32_t server_ip, time_t now) {
    if (!mac || mac_is_zero(mac))
        return;
    for (int i = 0; i < st->ndhcp_servers; i++) {
        if (st->dhcp_servers[i].used && mac_equal(st->dhcp_servers[i].mac, mac))
            return;
    }
    int known_other = st->ndhcp_servers > 0;
    int not_gateway = st->have_gateway_mac && !mac_equal(mac, st->gateway_mac);
    if (known_other || not_gateway) {
        char mac_s[18], ip_s[64], msg[256];
        mac_to_str(mac, mac_s, sizeof(mac_s));
        if (server_ip && ip_is_host(server_ip))
            ip_to_str(server_ip, ip_s, sizeof(ip_s));
        else
            snprintf(ip_s, sizeof(ip_s), "unknown");
        if (not_gateway)
            snprintf(msg, sizeof(msg), "DHCP server %s (%s) is not the gateway", mac_s, ip_s);
        else
            snprintf(msg, sizeof(msg), "Second DHCP server %s (%s)", mac_s, ip_s);
        alert_emit(st, ALERT_ROGUE_DHCP, mac_key(mac), msg, now);
    }
    if (st->ndhcp_servers < IDS_DHCP_SERVERS) {
        struct dhcp_server *s = &st->dhcp_servers[st->ndhcp_servers++];
        memset(s, 0, sizeof(*s));
        s->used = 1;
        memcpy(s->mac, mac, 6);
        s->ip = server_ip;
    }
}

void dhcp_handle(struct ids_state *st, const uint8_t *eth_src,
                 const struct ip_view *ip, const struct udp_view *udp, time_t now) {
    struct dhcp_msg msg;
    if (dhcp_parse(udp->payload, udp->payload_len, &msg) != 0)
        return;

    uint32_t client_ip = 0;
    if (ip_is_host(msg.yiaddr))
        client_ip = msg.yiaddr;
    else if (msg.have_requested && ip_is_host(msg.requested_ip))
        client_ip = msg.requested_ip;
    else if (ip_is_host(msg.ciaddr))
        client_ip = msg.ciaddr;

    uint32_t server_ip = 0;
    if (msg.have_server_id && ip_is_host(msg.server_id))
        server_ip = msg.server_id;
    else if (ip_is_host(msg.siaddr))
        server_ip = msg.siaddr;
    else if (ip_is_host(ip->src) && (msg.msg_type == 2 || msg.msg_type == 5))
        server_ip = ip->src;

    char client_ip_s[64], server_ip_s[64], client_mac_s[18], server_mac_s[18];
    if (client_ip)
        ip_to_str(client_ip, client_ip_s, sizeof(client_ip_s));
    else
        snprintf(client_ip_s, sizeof(client_ip_s), "-");
    if (server_ip)
        ip_to_str(server_ip, server_ip_s, sizeof(server_ip_s));
    else
        snprintf(server_ip_s, sizeof(server_ip_s), "-");
    mac_to_str(msg.chaddr, client_mac_s, sizeof(client_mac_s));
    if (eth_src)
        mac_to_str(eth_src, server_mac_s, sizeof(server_mac_s));
    else
        snprintf(server_mac_s, sizeof(server_mac_s), "-");

    int client_new = 0;
    int server_new = 0;
    if (msg.msg_type == 2 || msg.msg_type == 5) {
        db_log_packet(st, now, dhcp_type_name(msg.msg_type),
                      client_ip_s, client_mac_s, server_ip_s, server_mac_s);
        note_server(st, eth_src, server_ip, now);
        if (client_ip)
            inventory_observe(st, client_ip, msg.chaddr,
                              msg.hostname[0] ? msg.hostname : NULL,
                              now, &client_new, NULL);
        if (server_ip && eth_src)
            inventory_observe(st, server_ip, eth_src, NULL, now, &server_new, NULL);
    } else if (msg.msg_type == 1 || msg.msg_type == 3) {
        db_log_packet(st, now, dhcp_type_name(msg.msg_type),
                      client_ip_s, client_mac_s, server_ip_s, eth_src ? server_mac_s : "-");
        if (client_ip)
            inventory_observe(st, client_ip, msg.chaddr,
                              msg.hostname[0] ? msg.hostname : NULL,
                              now, &client_new, NULL);
        else if (msg.hostname[0])
            inventory_set_hostname_mac(st, msg.chaddr, msg.hostname, now);
    }

    if (msg.msg_type == 1 && !mac_is_zero(msg.chaddr) &&
        sweep_hit(st->dhcp_sweeps, IDS_DHCP_SWEEP_SLOTS, msg.chaddr, now,
                  IDS_SWEEP_WINDOW_SEC, IDS_DHCP_SWEEP_MIN)) {
        char alert[256];
        snprintf(alert, sizeof(alert), "DHCP discover flood from %s (%d in %ds)",
                 client_mac_s, IDS_DHCP_SWEEP_MIN, IDS_SWEEP_WINDOW_SEC);
        alert_emit(st, ALERT_DHCP_SWEEP, mac_key(msg.chaddr), alert, now);
    }

    if (!ids_in_learning(st, now)) {
        if (client_new) {
            char alert[256];
            snprintf(alert, sizeof(alert), "New device %s at %s via DHCP",
                     client_ip_s, client_mac_s);
            alert_emit(st, ALERT_NEW_DEVICE, client_ip, alert, now);
        }
        if (server_new && server_ip) {
            char alert[256];
            snprintf(alert, sizeof(alert), "New device %s at %s via DHCP",
                     server_ip_s, server_mac_s);
            alert_emit(st, ALERT_NEW_DEVICE, server_ip, alert, now);
        }
    }

    if (msg.wpad[0] && (msg.msg_type == 2 || msg.msg_type == 5) && eth_src) {
        int foreign = st->have_gateway_mac && !mac_equal(eth_src, st->gateway_mac);
        int unknown = !st->have_gateway_mac && !ids_in_learning(st, now);
        if (foreign || unknown) {
            char alert[256];
            snprintf(alert, sizeof(alert), "DHCP WPAD from %s url %.120s", server_mac_s, msg.wpad);
            alert_emit(st, ALERT_WPAD, mac_key(eth_src), alert, now);
        }
    }
}
