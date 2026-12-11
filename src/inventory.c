#include "ids.h"

#include <stdio.h>
#include <string.h>

struct device *inventory_find(struct ids_state *st, uint32_t ip) {
    for (int i = 0; i < st->ndevices; i++) {
        if (st->devices[i].used && st->devices[i].ip == ip)
            return &st->devices[i];
    }
    return NULL;
}

static void apply_mac(struct device *d, const uint8_t *mac, int *conflict) {
    if (d->have_trusted && !mac_equal(d->trusted_mac, mac)) {
        if (conflict)
            *conflict = 1;
    }
    if (!d->have_trusted) {
        memcpy(d->trusted_mac, mac, 6);
        d->have_trusted = 1;
    }
    if (!d->have_mac || !mac_equal(d->mac, mac)) {
        memcpy(d->mac, mac, 6);
        d->have_mac = 1;
        oui_lookup(d->mac, d->vendor, sizeof(d->vendor));
    }
}

struct device *inventory_observe(struct ids_state *st, uint32_t ip,
                                 const uint8_t *mac, const char *hostname,
                                 time_t now, int *is_new, int *conflict) {
    if (is_new)
        *is_new = 0;
    if (conflict)
        *conflict = 0;
    if (!ip_is_host(ip))
        return NULL;

    int saw_mac = mac && !mac_is_zero(mac);
    char name[64];
    name[0] = '\0';
    if (hostname && hostname[0])
        ids_copy_name(name, sizeof(name), hostname);

    struct device *d = inventory_find(st, ip);
    if (!d) {
        if (st->ndevices >= IDS_MAX_DEVICES) {
            if (!st->devices_full_warned) {
                fprintf(stderr, "device table full (%d)\n", IDS_MAX_DEVICES);
                st->devices_full_warned = 1;
            }
            return NULL;
        }
        d = &st->devices[st->ndevices++];
        memset(d, 0, sizeof(*d));
        d->used = 1;
        d->ip = ip;
        d->first_seen = now;
        d->last_seen = now;
        if (is_new)
            *is_new = 1;
        if (saw_mac)
            apply_mac(d, mac, conflict);
        if (name[0])
            snprintf(d->hostname, sizeof(d->hostname), "%s", name);
        db_save_device(st, d);
        d->last_saved = now;
        return d;
    }

    int changed = 0;
    d->last_seen = now;
    if (saw_mac) {
        int before_conflict = conflict ? *conflict : 0;
        uint8_t prev[6] = {0};
        int had = d->have_mac;
        if (had)
            memcpy(prev, d->mac, 6);
        apply_mac(d, mac, conflict);
        if ((conflict && *conflict != before_conflict) || !had || !mac_equal(prev, d->mac))
            changed = 1;
    }
    if (name[0] && strcmp(d->hostname, name) != 0) {
        snprintf(d->hostname, sizeof(d->hostname), "%s", name);
        changed = 1;
    }
    if (changed || d->last_saved == 0 || now > d->last_saved) {
        db_save_device(st, d);
        d->last_saved = now;
    }
    return d;
}

int inventory_set_hostname_mac(struct ids_state *st, const uint8_t *mac,
                               const char *hostname, time_t now) {
    char name[64];
    if (!mac || !hostname)
        return 0;
    ids_copy_name(name, sizeof(name), hostname);
    if (!name[0])
        return 0;
    int n = 0;
    for (int i = 0; i < st->ndevices; i++) {
        struct device *d = &st->devices[i];
        if (!d->used || !d->have_mac || !mac_equal(d->mac, mac))
            continue;
        if (strcmp(d->hostname, name) == 0)
            continue;
        snprintf(d->hostname, sizeof(d->hostname), "%s", name);
        d->last_seen = now;
        db_save_device(st, d);
        d->last_saved = now;
        n++;
    }
    return n;
}

void inventory_counts(const struct ids_state *st, time_t now, int *total, int *online) {
    int t = 0, on = 0;
    for (int i = 0; i < st->ndevices; i++) {
        const struct device *d = &st->devices[i];
        if (!d->used)
            continue;
        t++;
        if (now >= d->last_seen && (now - d->last_seen) < IDS_STALE_SEC)
            on++;
    }
    if (total)
        *total = t;
    if (online)
        *online = on;
}

void inventory_flush(struct ids_state *st) {
    for (int i = 0; i < st->ndevices; i++) {
        if (st->devices[i].used)
            db_save_device(st, &st->devices[i]);
    }
}
