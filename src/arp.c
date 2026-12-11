#include "ids.h"

#include <stdio.h>
#include <string.h>

static int recently_requested(struct ids_state *st, uint32_t ip, time_t now) {
    for (int i = 0; i < IDS_REQS; i++) {
        struct arp_req *r = &st->recent_reqs[i];
        if (!r->used)
            continue;
        if (r->tpa != ip)
            continue;
        if (now >= r->ts && now - r->ts <= IDS_ARP_REPLY_WAIT_SEC)
            return 1;
    }
    return 0;
}

static void note_request(struct ids_state *st, uint32_t tpa, time_t now) {
    struct arp_req *r = &st->recent_reqs[st->req_pos % IDS_REQS];
    r->tpa = tpa;
    r->ts = now;
    r->used = 1;
    st->req_pos++;
}

void arp_handle(struct ids_state *st, const struct frame_view *fv, time_t now) {
    const uint8_t *p = fv->payload;
    size_t len = fv->payload_len;
    if (len < 28)
        return;
    if (p[0] != 0x00 || p[1] != 0x01)
        return;
    if (p[2] != 0x08 || p[3] != 0x00)
        return;
    if (p[4] != 6 || p[5] != 4)
        return;
    unsigned op = ((unsigned)p[6] << 8) | p[7];
    if (op != 1 && op != 2)
        return;

    uint8_t sha[6], tha[6];
    uint32_t spa = 0, tpa = 0;
    memcpy(sha, p + 8, 6);
    memcpy(&spa, p + 14, 4);
    memcpy(tha, p + 18, 6);
    memcpy(&tpa, p + 24, 4);

    char spa_s[64], tpa_s[64], sha_s[18], tha_s[18];
    ip_to_str(spa, spa_s, sizeof(spa_s));
    ip_to_str(tpa, tpa_s, sizeof(tpa_s));
    mac_to_str(sha, sha_s, sizeof(sha_s));
    mac_to_str(tha, tha_s, sizeof(tha_s));

    int grat = (op == 2 && spa == tpa && ip_is_host(spa));
    const char *opstr = (op == 1) ? "REQ" : (grat ? "GRAT" : "REP");
    db_log_packet(st, now, opstr, spa_s, sha_s, tpa_s, tha_s);

    if (fv->have_src && !mac_is_zero(fv->src) && !mac_equal(fv->src, sha) && ip_is_host(spa)) {
        char msg[256];
        char eth_s[18];
        mac_to_str(fv->src, eth_s, sizeof(eth_s));
        snprintf(msg, sizeof(msg),
                 "Ethernet source %s does not match ARP sender %s for %s",
                 eth_s, sha_s, spa_s);
        alert_emit(st, ALERT_MAC_CONFLICT, spa ^ 0x45544800u, msg, now);
    }

    if (op == 1) {
        if (ip_is_host(tpa))
            note_request(st, tpa, now);
        if (st->have_dark && tpa == st->dark_ip) {
            char msg[192];
            snprintf(msg, sizeof(msg), "ARP who-has for dark address %s from %s", tpa_s, sha_s);
            alert_emit(st, ALERT_DARK_PROBE, tpa ^ mac_key(sha), msg, now);
        } else if (!ids_in_learning(st, now) && ip_is_host(tpa) &&
                   tpa != st->gateway_ip && !inventory_find(st, tpa) &&
                   !(st->have_gateway_mac && mac_equal(sha, st->gateway_mac))) {
            char msg[192];
            snprintf(msg, sizeof(msg), "ARP who-has for unknown %s from %s", tpa_s, sha_s);
            alert_emit(st, ALERT_DARK_PROBE, tpa ^ mac_key(sha), msg, now);
        }
        if (!mac_is_zero(sha) &&
            sweep_hit(st->arp_sweeps, IDS_SWEEP_SLOTS, sha, now,
                      IDS_SWEEP_WINDOW_SEC, IDS_ARP_SWEEP_MIN)) {
            char msg[256];
            snprintf(msg, sizeof(msg), "ARP sweep from %s (%d who-has in %ds)",
                     sha_s, IDS_ARP_SWEEP_MIN, IDS_SWEEP_WINDOW_SEC);
            alert_emit(st, ALERT_ARP_SWEEP, mac_key(sha), msg, now);
        }
    }

    int learned_gw = 0;
    int gateway = st->gateway_ip && spa == st->gateway_ip;
    if (gateway && !st->have_gateway_mac && !mac_is_zero(sha)) {
        memcpy(st->gateway_mac, sha, 6);
        st->have_gateway_mac = 1;
        learned_gw = 1;
    }

    int is_new = 0, conflict = 0;
    struct device *dev = inventory_observe(st, spa, sha, NULL, now, &is_new, &conflict);

    int gateway_bad = gateway && st->have_gateway_mac && !learned_gw &&
                      !mac_is_zero(sha) && !mac_equal(sha, st->gateway_mac);
    if (gateway_bad) {
        char msg[256];
        char gw_s[18];
        mac_to_str(st->gateway_mac, gw_s, sizeof(gw_s));
        snprintf(msg, sizeof(msg), "Gateway %s claimed by %s, trusted %s",
                 spa_s, sha_s, gw_s);
        alert_emit(st, ALERT_GATEWAY_CLAIM, spa, msg, now);
        if (dev) {
            memcpy(dev->trusted_mac, st->gateway_mac, 6);
            dev->have_trusted = 1;
            db_save_device(st, dev);
        }
    } else if (conflict && dev) {
        char msg[256];
        char old_s[18];
        mac_to_str(dev->trusted_mac, old_s, sizeof(old_s));
        snprintf(msg, sizeof(msg), "IP %s changed MAC from %s to %s",
                 spa_s, old_s, sha_s);
        alert_emit(st, ALERT_MAC_CONFLICT, spa, msg, now);
    } else if (is_new && !ids_in_learning(st, now)) {
        char msg[256];
        if (dev && dev->vendor[0])
            snprintf(msg, sizeof(msg), "New device %s at %s (%s)", spa_s, sha_s, dev->vendor);
        else
            snprintf(msg, sizeof(msg), "New device %s at %s", spa_s, sha_s);
        alert_emit(st, ALERT_NEW_DEVICE, spa, msg, now);
    }

    if (op == 2 && gateway && !gateway_bad)
        presence_on_gateway_reply(st, now);

    int learning = ids_in_learning(st, now);
    if (grat && (!learning || conflict || gateway_bad)) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Gratuitous ARP for %s from %s", spa_s, sha_s);
        alert_emit(st, ALERT_GRAT_ARP, spa, msg, now);
    }

    if (op == 2 && !grat && !learning && ip_is_host(spa) &&
        !recently_requested(st, spa, now)) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Unsolicited ARP reply for %s from %s", spa_s, sha_s);
        alert_emit(st, ALERT_UNSOLICITED_REPLY, spa, msg, now);
    }
}
