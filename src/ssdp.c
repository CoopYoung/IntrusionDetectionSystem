#include "ids.h"

#include <stdio.h>
#include <string.h>

static const char *header_value(const char *msg, const char *key) {
    size_t klen = strlen(key);
    const char *p = msg;
    while (*p) {
        if ((p == msg || p[-1] == '\n') && strncasecmp(p, key, klen) == 0 && p[klen] == ':') {
            p += klen + 1;
            while (*p == ' ' || *p == '\t')
                p++;
            return p;
        }
        p++;
    }
    return NULL;
}

static void copy_header(char *dst, size_t dst_len, const char *val) {
    size_t i = 0;
    if (!val || dst_len == 0) {
        if (dst_len)
            dst[0] = '\0';
        return;
    }
    while (val[i] && val[i] != '\r' && val[i] != '\n' && i + 1 < dst_len) {
        unsigned char c = (unsigned char)val[i];
        if (c < 32 || c == 127)
            break;
        dst[i] = (char)c;
        i++;
    }
    dst[i] = '\0';
}

void ssdp_handle(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                 const uint8_t *payload, size_t len, time_t now) {
    char msg[1500];
    char nt[64], stype[64], server[48], usn[48], friendly[48], name[48];
    int is_new = 0;
    const char *host = NULL;
    struct device *existing;
    if (!st || !payload || len < 16 || !ip_is_host(src_ip))
        return;
    if (len >= sizeof(msg))
        len = sizeof(msg) - 1;
    memcpy(msg, payload, len);
    msg[len] = '\0';
    if (strncmp(msg, "NOTIFY ", 7) != 0 && strncmp(msg, "M-SEARCH ", 9) != 0 &&
        strncmp(msg, "HTTP/", 5) != 0)
        return;

    copy_header(nt, sizeof(nt), header_value(msg, "NT"));
    if (!nt[0])
        copy_header(nt, sizeof(nt), header_value(msg, "ST"));
    copy_header(server, sizeof(server), header_value(msg, "SERVER"));
    copy_header(usn, sizeof(usn), header_value(msg, "USN"));
    copy_header(friendly, sizeof(friendly), header_value(msg, "FRIENDLYNAME"));
    if (!friendly[0])
        copy_header(friendly, sizeof(friendly), header_value(msg, "FRIENDLY-NAME"));
    if (!nt[0] && !friendly[0] && !server[0] && !usn[0])
        return;
    if (strcasestr(nt, "WANIPConnection") || strcasestr(nt, "WANPPPConnection")) {
        char ip[64];
        char alert[192];
        ip_to_str(src_ip, ip, sizeof(ip));
        snprintf(alert, sizeof(alert), "UPnP port-mapping offer from %s (%s)", ip, nt);
        alert_emit(st, ALERT_UPNP, src_ip, alert, now);
    }

    if (friendly[0])
        snprintf(name, sizeof(name), "%s", friendly);
    else if (server[0])
        snprintf(name, sizeof(name), "%s", server);
    else
        snprintf(name, sizeof(name), "%s", usn);
    snprintf(stype, sizeof(stype), "%s", nt[0] ? nt : "ssdp");

    existing = inventory_find(st, src_ip);
    if (friendly[0] && (!existing || !existing->hostname[0]))
        host = friendly;
    inventory_observe(st, src_ip, eth_src, host, now, &is_new, NULL);
    if (is_new && !ids_in_learning(st, now)) {
        char ip[64];
        char alert[192];
        ip_to_str(src_ip, ip, sizeof(ip));
        if (friendly[0])
            snprintf(alert, sizeof(alert), "New device %s (%s) via SSDP", ip, friendly);
        else
            snprintf(alert, sizeof(alert), "New device %s via SSDP", ip);
        alert_emit(st, ALERT_NEW_DEVICE, src_ip, alert, now);
    }
    inventory_add_service(st, src_ip, eth_src, name, stype, 1900, now, 1);
}
