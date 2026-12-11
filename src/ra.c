#include "ids.h"

#include <stdio.h>
#include <string.h>

static int ra_known(struct ids_state *st, const uint8_t mac[6]) {
    for (int i = 0; i < st->nra; i++) {
        if (st->ra_routers[i].used && mac_equal(st->ra_routers[i].mac, mac))
            return 1;
    }
    return 0;
}

void ra_handle(struct ids_state *st, const struct frame_view *fv, time_t now) {
    const uint8_t *p;
    char mac_s[18];
    char msg[160];
    int alert;
    if (!st || !fv || !fv->payload || fv->payload_len < 56)
        return;
    p = fv->payload;
    if ((p[0] >> 4) != 6 || p[6] != 58 || p[40] != 134)
        return;
    if (!fv->have_src || mac_is_zero(fv->src) || (fv->src[0] & 0x01))
        return;
    if (ra_known(st, fv->src))
        return;
    alert = ids_in_learning(st, now) ? st->nra > 0 : 1;
    if (st->nra < IDS_RA_ROUTERS) {
        struct ra_router *r = &st->ra_routers[st->nra++];
        memset(r, 0, sizeof(*r));
        r->used = 1;
        memcpy(r->mac, fv->src, 6);
    }
    if (!alert)
        return;
    mac_to_str(fv->src, mac_s, sizeof(mac_s));
    snprintf(msg, sizeof(msg), "IPv6 router advertisement from %s", mac_s);
    alert_emit(st, ALERT_IPV6_RA, mac_key(fv->src), msg, now);
}

void note_local_mac(struct ids_state *st, const uint8_t mac[6], time_t now) {
    int n = 0;
    int seen = 0;
    struct local_mac *free_slot = NULL;
    char mac_s[18];
    char msg[128];
    if (!st || !mac || mac_is_zero(mac) || (mac[0] & 0x01) || !mac_is_local(mac))
        return;
    for (int i = 0; i < IDS_LOCAL_SLOTS; i++) {
        struct local_mac *s = &st->local_macs[i];
        if (!s->used)
            continue;
        if (now < s->ts || now - s->ts >= IDS_LOCAL_WINDOW_SEC) {
            s->used = 0;
            continue;
        }
        if (mac_equal(s->mac, mac))
            seen = 1;
    }
    if (!seen) {
        for (int i = 0; i < IDS_LOCAL_SLOTS; i++) {
            if (!st->local_macs[i].used) {
                free_slot = &st->local_macs[i];
                break;
            }
        }
        if (!free_slot)
            free_slot = &st->local_macs[0];
        memset(free_slot, 0, sizeof(*free_slot));
        free_slot->used = 1;
        memcpy(free_slot->mac, mac, 6);
        free_slot->ts = now;
    }
    for (int i = 0; i < IDS_LOCAL_SLOTS; i++) {
        if (st->local_macs[i].used)
            n++;
    }
    if (n != IDS_LOCAL_BURST)
        return;
    mac_to_str(mac, mac_s, sizeof(mac_s));
    snprintf(msg, sizeof(msg), "%d new locally administered MACs in %ds (latest %s)",
             n, IDS_LOCAL_WINDOW_SEC, mac_s);
    alert_emit(st, ALERT_MAC_BURST, mac_key(mac), msg, now);
}
