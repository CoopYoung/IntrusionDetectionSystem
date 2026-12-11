#include "ids.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

/* Stand-in for the article's IsolationForest. score = -|z| / 4, so |z| == 2
 * is the same -0.5 cutoff the Python detector uses. The model is the first
 * IDS_TA_MIN_SAMPLES quiet TCP packets, then it is frozen. */

static struct ta_flow *ta_slot(struct ids_state *st, uint32_t src, uint32_t dst,
                               uint16_t sport, uint16_t dport, time_t now) {
    struct ta_flow *free_slot = NULL;
    struct ta_flow *oldest = NULL;

    for (int i = 0; i < IDS_TA_FLOWS; i++) {
        struct ta_flow *f = &st->ta_flows[i];
        if (!f->used) {
            if (!free_slot)
                free_slot = f;
            continue;
        }
        if (f->src == src && f->dst == dst && f->sport == sport && f->dport == dport)
            return f;
        if (!oldest || f->last < oldest->last)
            oldest = f;
    }

    if (!free_slot) {
        if (!st->ta_full_warned) {
            fprintf(stderr, "traffic flow table full (%d), reusing the oldest row\n",
                    IDS_TA_FLOWS);
            st->ta_full_warned = 1;
        }
        free_slot = oldest;
    }
    if (!free_slot)
        return NULL;

    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->src = src;
    free_slot->dst = dst;
    free_slot->sport = sport;
    free_slot->dport = dport;
    free_slot->start = now;
    free_slot->last = now;
    return free_slot;
}

static void model_update(struct ta_model *m, double size, double pkt_rate, double byte_rate) {
    double x[3] = {size, pkt_rate, byte_rate};
    m->samples++;
    for (int i = 0; i < 3; i++) {
        double d = x[i] - m->mean[i];
        m->mean[i] += d / (double)m->samples;
        m->m2[i] += d * (x[i] - m->mean[i]);
    }
}

static double feature_z(const struct ta_model *m, int i, double x) {
    double var;
    if (m->samples < 2)
        return 0;
    var = m->m2[i] / (double)(m->samples - 1);
    if (var < 1e-6) {
        if (fabs(x - m->mean[i]) <= 1.0)
            return 0;
        return 8.0;
    }
    return (x - m->mean[i]) / sqrt(var);
}

/* Returns 1 and writes a score when the baseline is ready. */
static int anomaly_score(const struct ta_model *m, double size, double pkt_rate,
                         double byte_rate, double *score) {
    double xs[3];
    double max_abs = 0;
    if (m->samples < IDS_TA_MIN_SAMPLES)
        return 0;
    xs[0] = size;
    xs[1] = pkt_rate;
    xs[2] = byte_rate;
    for (int i = 0; i < 3; i++) {
        double z = fabs(feature_z(m, i, xs[i]));
        if (z > max_abs)
            max_abs = z;
    }
    *score = -max_abs / 4.0;
    return 1;
}

static double confidence_of(double score) {
    double c = fabs(score);
    if (c > 1.0)
        c = 1.0;
    return c;
}

static void emit_flow(struct ids_state *st, int type, const char *label,
                      const struct ta_flow *f, double rate, unsigned window,
                      double confidence, double score, unsigned size, int with_score,
                      time_t now) {
    char src[16], dst[16], msg[256];
    ip_to_str(f->src, src, sizeof(src));
    ip_to_str(f->dst, dst, sizeof(dst));
    if (with_score) {
        snprintf(msg, sizeof(msg),
                 "%s %s:%u -> %s:%u score %.2f confidence %.2f size %u rate %.0f window %u",
                 label, src, (unsigned)f->sport, dst, (unsigned)f->dport,
                 score, confidence, size, rate, window);
    } else {
        snprintf(msg, sizeof(msg),
                 "%s %s:%u -> %s:%u rate %.0f pkt/s window %u confidence %.2f",
                 label, src, (unsigned)f->sport, dst, (unsigned)f->dport,
                 rate, window, confidence);
    }
    alert_emit(st, type, f->src, msg, now);
}

void traffic_analyze(struct ids_state *st, const struct ip_view *ip, time_t now) {
    struct tcp_view tcp;
    struct ta_flow *f;
    unsigned size, window = 0;
    double duration, pkt_rate, byte_rate, score = 0;
    int syn, scan, odd, trained;

    if (!st || !ip || ip->proto != 6)
        return;
    if (tcp_parse(ip->l4, ip->l4_len, &tcp) != 0)
        return;
    if (ip->l4_len >= 16)
        window = ((unsigned)ip->l4[14] << 8) | ip->l4[15];

    f = ta_slot(st, ip->src, ip->dst, tcp.sport, tcp.dport, now);
    if (!f)
        return;

    size = ip->tot_len ? ip->tot_len : (unsigned)(20u + ip->l4_len);
    f->packets++;
    f->bytes += size;
    f->last = now;
    if (!f->start)
        f->start = now;

    /* Same-second bursts have a zero span. Treat that as one second so the
     * rate is the packet count, instead of dividing by zero. */
    duration = 1.0;
    if (f->last > f->start)
        duration = (double)(f->last - f->start);
    pkt_rate = (double)f->packets / duration;
    byte_rate = (double)f->bytes / duration;

    syn = (tcp.flags == 0x02) && pkt_rate > IDS_SYN_FLOOD_RATE;
    scan = size < IDS_PORT_SCAN_SIZE && pkt_rate > IDS_PORT_SCAN_RATE;
    trained = anomaly_score(&st->ta_model, (double)size, pkt_rate, byte_rate, &score);
    odd = trained && score < -0.5;

    if (syn)
        emit_flow(st, ALERT_SYN_FLOOD, "SYN flood", f, pkt_rate, window, 1.0, 0, size, 0, now);
    if (scan)
        emit_flow(st, ALERT_PORT_SCAN, "Port scan", f, pkt_rate, window, 1.0, 0, size, 0, now);
    if (odd)
        emit_flow(st, ALERT_ANOMALY, "Anomaly", f, pkt_rate, window,
                  confidence_of(score), score, size, 1, now);

    /* Score this packet against the baseline first. Skip the update when the
     * point is already a signature or an outlier so it does not become normal. */
    if (!trained && !syn && !scan)
        model_update(&st->ta_model, (double)size, pkt_rate, byte_rate);
}
