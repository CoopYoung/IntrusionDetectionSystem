#include "ids.h"

#include <stdio.h>
#include <string.h>

static int cooldown_hot(struct ids_state *st, int type, uint32_t key, time_t now) {
    int free_slot = -1;
    int oldest = 0;
    int have_oldest = 0;
    for (int i = 0; i < IDS_COOLDOWNS; i++) {
        struct cooldown *c = &st->cooldowns[i];
        if (!c->used) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }
        if (!have_oldest || c->last < st->cooldowns[oldest].last) {
            oldest = i;
            have_oldest = 1;
        }
        if (c->type != type || c->key != key)
            continue;
        if (now >= c->last && now - c->last < IDS_COOLDOWN_SEC)
            return 1;
        c->last = now;
        return 0;
    }
    int slot = free_slot >= 0 ? free_slot : oldest;
    struct cooldown *c = &st->cooldowns[slot];
    c->used = 1;
    c->type = type;
    c->key = key;
    c->last = now;
    return 0;
}

int alert_emit(struct ids_state *st, int type, uint32_t key, const char *msg, time_t ts) {
    if (!msg)
        msg = "";
    if (cooldown_hot(st, type, key, ts))
        return 0;

    const char *name = alert_type_name(type);
    if (st->ins_alert) {
        sqlite3_reset(st->ins_alert);
        sqlite3_clear_bindings(st->ins_alert);
        sqlite3_bind_int64(st->ins_alert, 1, (sqlite3_int64)ts);
        sqlite3_bind_text(st->ins_alert, 2, name, -1, SQLITE_STATIC);
        sqlite3_bind_text(st->ins_alert, 3, msg, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st->ins_alert) != SQLITE_DONE)
            fprintf(stderr, "alert insert: %s\n", sqlite3_errmsg(st->db));
    }
    if (type >= 0 && type < ALERT_TYPE_COUNT)
        st->stats.alerts[type]++;
    fprintf(stderr, "[ALERT] %s: %s\n", name, msg);
    if (st->ring_on)
        ring_dump(st, name, ts);
    notify_enqueue(st, name, msg, ts);
    return 1;
}
