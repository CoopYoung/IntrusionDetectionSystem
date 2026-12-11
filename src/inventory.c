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
        if (saw_mac)
            note_local_mac(st, mac, now);
        if (name[0])
            snprintf(d->hostname, sizeof(d->hostname), "%s", name);
        db_save_device(st, d);
        d->last_saved = now;
        presence_note_seen(st, d, now);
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
        if (d->hostname[0]) {
            char ips[64];
            char msg[192];
            ip_to_str(d->ip, ips, sizeof(ips));
            snprintf(msg, sizeof(msg), "Hostname for %s changed from %.48s to %.48s",
                     ips, d->hostname, name);
            db_log_event(st, now, d->ip, "hostname", msg);
        }
        snprintf(d->hostname, sizeof(d->hostname), "%s", name);
        changed = 1;
    }
    if (changed || d->last_saved == 0 || now > d->last_saved) {
        db_save_device(st, d);
        d->last_saved = now;
    }
    presence_note_seen(st, d, now);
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
        if (d->hostname[0]) {
            char ips[64];
            char msg[192];
            ip_to_str(d->ip, ips, sizeof(ips));
            snprintf(msg, sizeof(msg), "Hostname for %s changed from %.48s to %.48s",
                     ips, d->hostname, name);
            db_log_event(st, now, d->ip, "hostname", msg);
        }
        snprintf(d->hostname, sizeof(d->hostname), "%s", name);
        d->last_seen = now;
        db_save_device(st, d);
        d->last_saved = now;
        presence_note_seen(st, d, now);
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

int inventory_set_watched(struct ids_state *st, uint32_t ip, int watched) {
    struct device *d = inventory_find(st, ip);
    if (!d)
        return -1;
    d->watched = watched ? 1 : 0;
    if (!d->watched)
        d->offline_alerted = 0;
    db_save_device(st, d);
    d->last_saved = time(NULL);
    return 0;
}

int inventory_add_service(struct ids_state *st, uint32_t ip, const uint8_t *mac,
                          const char *name, const char *stype, unsigned port,
                          time_t now, int log_event) {
    struct service_rec *slot = NULL;
    struct service_rec *other = NULL;
    struct service_rec *free_slot = NULL;
    int for_ip = 0;
    char trimmed_name[48];
    char trimmed_type[64];
    if (!st || !name || !stype || !name[0] || !stype[0] || !ip_is_host(ip))
        return -1;
    if (port > 65535)
        port = 0;
    snprintf(trimmed_name, sizeof(trimmed_name), "%.47s", name);
    snprintf(trimmed_type, sizeof(trimmed_type), "%.63s", stype);
    if (!inventory_find(st, ip)) {
        int is_new = 0;
        if (!log_event)
            return -1;
        inventory_observe(st, ip, mac, NULL, now, &is_new, NULL);
        if (!inventory_find(st, ip))
            return -1;
        if (is_new && !ids_in_learning(st, now)) {
            char ips[64];
            char msg[192];
            ip_to_str(ip, ips, sizeof(ips));
            snprintf(msg, sizeof(msg), "New device %s via service discovery", ips);
            alert_emit(st, ALERT_NEW_DEVICE, ip, msg, now);
        }
    }
    for (int i = 0; i < IDS_MAX_SERVICES; i++) {
        struct service_rec *s = &st->services[i];
        if (!s->used) {
            if (!free_slot)
                free_slot = s;
            continue;
        }
        if (strcmp(s->name, trimmed_name) == 0 && strcmp(s->stype, trimmed_type) == 0) {
            if (s->ip == ip)
                slot = s;
            else if (!other)
                other = s;
        }
        if (s->ip == ip)
            for_ip++;
    }
    if (!slot && other) {
        char old_ip[64], new_ip[64], msg[256];
        ip_to_str(other->ip, old_ip, sizeof(old_ip));
        ip_to_str(ip, new_ip, sizeof(new_ip));
        snprintf(msg, sizeof(msg), "Service %.40s %.40s announced by %s, already bound to %s",
                 trimmed_name, trimmed_type, new_ip, old_ip);
        alert_emit(st, ALERT_SERVICE_CONFLICT, ip, msg, now);
        return -1;
    }
    if (slot) {
        slot->last_seen = now;
        if (port)
            slot->port = (uint16_t)port;
        db_save_service(st, slot);
        return 0;
    }
    if (for_ip >= IDS_SERVICES_PER_DEVICE)
        return -1;
    if (!free_slot) {
        if (!st->services_full_warned) {
            fprintf(stderr, "service table full (%d)\n", IDS_MAX_SERVICES);
            st->services_full_warned = 1;
        }
        return -1;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->ip = ip;
    snprintf(free_slot->name, sizeof(free_slot->name), "%s", trimmed_name);
    snprintf(free_slot->stype, sizeof(free_slot->stype), "%s", trimmed_type);
    free_slot->port = (uint16_t)port;
    free_slot->last_seen = now;
    db_save_service(st, free_slot);
    if (log_event) {
        char ips[64];
        char msg[256];
        ip_to_str(ip, ips, sizeof(ips));
        snprintf(msg, sizeof(msg), "Service %.47s %.63s port %u on %.63s",
                 trimmed_name, trimmed_type, port, ips);
        db_log_event(st, now, ip, "service", msg);
    }
    return 1;
}

void inventory_flush(struct ids_state *st) {
    for (int i = 0; i < st->ndevices; i++) {
        if (st->devices[i].used)
            db_save_device(st, &st->devices[i]);
    }
}
