#ifndef IDS_H
#define IDS_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <sqlite3.h>
#include <pcap.h>

#define IDS_MAX_DEVICES 1024
#define IDS_MAX_FLOWS 512
#define IDS_MAX_LISTENERS 256
#define IDS_MAX_SCANS 64
#define IDS_REQS 128
#define IDS_SWEEP_SLOTS 128
#define IDS_DHCP_SWEEP_SLOTS 64
#define IDS_COOLDOWNS 256
#define IDS_DHCP_SERVERS 16
#define IDS_SCAN_PORTS 32
#define IDS_SCAN_HOSTS 32
#define IDS_TA_FLOWS 256
#define IDS_TA_MIN_SAMPLES 30
#define IDS_SYN_FLOOD_RATE 100.0
#define IDS_PORT_SCAN_RATE 50.0
#define IDS_PORT_SCAN_SIZE 100

#define IDS_STALE_SEC 300
#define IDS_COOLDOWN_SEC 60
#define IDS_SWEEP_WINDOW_SEC 10
#define IDS_ARP_SWEEP_MIN 30
#define IDS_DHCP_SWEEP_MIN 8
#define IDS_SYN_WINDOW_SEC 10
#define IDS_SYN_PORT_MIN 20
#define IDS_SYN_HOST_MIN 30
#define IDS_ARP_REPLY_WAIT_SEC 5
#define IDS_PACKET_RETAIN_SEC 86400
#define IDS_PACKET_MAX_ROWS 50000
#define IDS_DNS_MAX_ROWS 20000
#define IDS_FLOW_RETAIN_SEC 86400
#define IDS_PURGE_INTERVAL_SEC 60
#define IDS_FLOW_FLUSH_SEC 5
#define IDS_HEARTBEAT_SEC 60
#define IDS_CHECKPOINT_SEC 300
#define IDS_RING_SLOTS 256
#define IDS_RING_SLOT_MAX 1514
#define IDS_RING_MAX_FILES 20
#define IDS_DEFAULT_LEARN_SEC 60
#define IDS_DEFAULT_HTTP_PORT 8080
#define IDS_SNAPLEN 2048

#define IDS_DEFAULT_IFACE "wlan0"
#define IDS_DEFAULT_DB "/var/lib/ids/ids.db"
#define IDS_DEFAULT_DASHBOARD "/usr/local/share/ids/dashboard"
#define IDS_DEFAULT_BIND "0.0.0.0"
#define IDS_DEFAULT_RING "/var/lib/ids/rings"

#define IDS_ARP_PROBE_SEC 30
#define IDS_GATEWAY_MISS_MAX 2
#define IDS_WATCH_QUIET_SEC 900
#define IDS_EVENT_RETAIN_SEC 604800
#define IDS_EVENT_MAX_ROWS 5000
#define IDS_MAX_SERVICES 256
#define IDS_SERVICES_PER_DEVICE 8
#define IDS_NOTIFY_QUEUE 16
#define IDS_NAME_SLOTS 64
#define IDS_NAME_WINDOW_SEC 5
#define IDS_RA_ROUTERS 8
#define IDS_LOCAL_SLOTS 16
#define IDS_LOCAL_WINDOW_SEC 60
#define IDS_LOCAL_BURST 5
#define IDS_CLEAR_SLOTS 64
#define IDS_BAD_NAMES 128
#define IDS_BAD_NAME_LEN 64

enum {
    ALERT_MAC_CONFLICT = 0,
    ALERT_NEW_DEVICE,
    ALERT_GRAT_ARP,
    ALERT_GATEWAY_CLAIM,
    ALERT_UNSOLICITED_REPLY,
    ALERT_ROGUE_DHCP,
    ALERT_ARP_SWEEP,
    ALERT_DHCP_SWEEP,
    ALERT_SYN_SCAN,
    ALERT_NEW_LISTENER,
    ALERT_DNS_QUERY,
    ALERT_SYN_FLOOD,
    ALERT_PORT_SCAN,
    ALERT_ANOMALY,
    ALERT_GATEWAY_DOWN,
    ALERT_GATEWAY_UP,
    ALERT_DEVICE_OFFLINE,
    ALERT_DEVICE_ONLINE,
    ALERT_IPV6_RA,
    ALERT_NAME_REPLY,
    ALERT_WPAD,
    ALERT_DARK_PROBE,
    ALERT_MAC_BURST,
    ALERT_UPNP,
    ALERT_BAD_DNS,
    ALERT_CLEARTEXT,
    ALERT_SERVICE_CONFLICT,
    ALERT_TYPE_COUNT
};

struct buf {
    char *data;
    size_t len;
    size_t cap;
};

struct device {
    uint32_t ip;
    uint8_t mac[6];
    uint8_t trusted_mac[6];
    int have_mac;
    int have_trusted;
    char hostname[64];
    char vendor[32];
    time_t first_seen;
    time_t last_seen;
    time_t last_saved;
    int used;
    int watched;
    int seen_this_run;
    int offline_alerted;
};

struct service_rec {
    uint32_t ip;
    char name[48];
    char stype[64];
    uint16_t port;
    time_t last_seen;
    int used;
};

struct notify_job {
    char type[32];
    char message[192];
    time_t ts;
    int used;
};

struct ids_stats {
    time_t start;
    uint64_t packets;
    uint64_t arp_packets;
    uint64_t dhcp_packets;
    uint64_t mdns_packets;
    uint64_t flow_packets;
    uint64_t dns_queries;
    uint64_t drops;
    uint64_t alerts[ALERT_TYPE_COUNT];
};

struct cooldown {
    int type;
    uint32_t key;
    time_t last;
    int used;
};

struct arp_req {
    uint32_t tpa;
    time_t ts;
    int used;
};

struct sweep_bucket {
    uint8_t mac[6];
    int count;
    time_t start;
    int alerted;
    int used;
};

struct dhcp_server {
    uint8_t mac[6];
    uint32_t ip;
    int used;
};

struct flow_rec {
    uint32_t src;
    uint32_t dst;
    uint16_t sport;
    uint16_t dport;
    uint8_t proto;
    uint64_t bytes;
    uint64_t packets;
    time_t first_seen;
    time_t last_seen;
    int used;
    int dirty;
};

struct scan_track {
    uint32_t src;
    time_t start;
    int unique_ports;
    int unique_hosts;
    int alerted;
    int used;
    uint16_t ports[IDS_SCAN_PORTS];
    int nports;
    uint32_t hosts[IDS_SCAN_HOSTS];
    int nhosts;
};

struct listener {
    uint32_t ip;
    uint16_t port;
    int used;
    int alerted;
};

struct ta_flow {
    uint32_t src;
    uint32_t dst;
    uint16_t sport;
    uint16_t dport;
    uint32_t packets;
    uint64_t bytes;
    time_t start;
    time_t last;
    int used;
};

/* Online mean and second moment for packet size, packet rate, and byte rate. */
struct ta_model {
    unsigned samples;
    double mean[3];
    double m2[3];
};

struct ring_slot {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t len;
    uint32_t orig_len;
    uint8_t data[IDS_RING_SLOT_MAX];
};

struct frame_view {
    uint8_t src[6];
    uint8_t dst[6];
    int have_src;
    uint16_t ethertype;
    const uint8_t *payload;
    size_t payload_len;
};

struct ip_view {
    uint32_t src;
    uint32_t dst;
    uint8_t proto;
    const uint8_t *l4;
    size_t l4_len;
    unsigned tot_len;
};

struct udp_view {
    uint16_t sport;
    uint16_t dport;
    const uint8_t *payload;
    size_t payload_len;
};

struct tcp_view {
    uint16_t sport;
    uint16_t dport;
    uint8_t flags;
    const uint8_t *payload;
    size_t payload_len;
};

struct dhcp_msg {
    uint8_t msg_type;
    uint8_t chaddr[6];
    uint32_t ciaddr;
    uint32_t yiaddr;
    uint32_t siaddr;
    uint32_t requested_ip;
    uint32_t server_id;
    int have_requested;
    int have_server_id;
    char hostname[64];
    char wpad[96];
};

struct name_slot {
    char name[48];
    uint8_t mac[6];
    time_t ts;
    int used;
    int is_query;
};

struct ra_router {
    uint8_t mac[6];
    int used;
};

struct local_mac {
    uint8_t mac[6];
    time_t ts;
    int used;
};

struct clear_slot {
    uint32_t ip;
    uint16_t port;
    int used;
};

struct ids_state {
    char iface[32];
    char mirror_iface[32];
    char dbpath[512];
    char dashboard_dir[512];
    char bind_addr[64];
    char token[128];
    char ring_dir[512];

    int learn_sec;
    int http_port;
    int had_baseline;
    int running;
    int single_mirror;

    uint32_t gateway_ip;
    uint8_t gateway_mac[6];
    int have_gateway_mac;

    int packet_retain_sec;
    int packet_max_rows;
    int dns_max_rows;
    int ring_max_files;
    int ring_on;

    time_t last_purge;
    time_t last_flow_flush;
    time_t last_heartbeat;
    time_t last_checkpoint;

    struct ids_stats stats;

    struct device devices[IDS_MAX_DEVICES];
    int ndevices;
    int devices_full_warned;

    struct cooldown cooldowns[IDS_COOLDOWNS];
    struct arp_req recent_reqs[IDS_REQS];
    unsigned req_pos;

    struct sweep_bucket arp_sweeps[IDS_SWEEP_SLOTS];
    struct sweep_bucket dhcp_sweeps[IDS_DHCP_SWEEP_SLOTS];

    struct dhcp_server dhcp_servers[IDS_DHCP_SERVERS];
    int ndhcp_servers;

    struct flow_rec flows[IDS_MAX_FLOWS];
    int nflows;
    int flows_full_warned;

    struct scan_track scans[IDS_MAX_SCANS];
    struct listener listeners[IDS_MAX_LISTENERS];
    int nlisteners;
    int listeners_full_warned;

    struct ta_flow ta_flows[IDS_TA_FLOWS];
    struct ta_model ta_model;
    int ta_full_warned;

    uint8_t host_mac[6];
    int have_host_mac;
    time_t last_gw_probe;
    int gw_reply_since_probe;
    int gw_misses;
    int gateway_down;

    struct service_rec services[IDS_MAX_SERVICES];
    int services_full_warned;

    char notify_host[128];
    char notify_path[160];
    int notify_port;
    int notify_on;
    int notify_fail_logged;
    uint64_t notify_failures;
    struct notify_job notify_q[IDS_NOTIFY_QUEUE];
    int notify_head;
    int notify_count;

    uint32_t dark_ip;
    int have_dark;
    char bad_names[IDS_BAD_NAMES][IDS_BAD_NAME_LEN];
    int nbad_names;

    struct name_slot names[IDS_NAME_SLOTS];
    struct ra_router ra_routers[IDS_RA_ROUTERS];
    int nra;
    struct local_mac local_macs[IDS_LOCAL_SLOTS];
    struct clear_slot clear_seen[IDS_CLEAR_SLOTS];
    int clear_full_warned;

    sqlite3 *db;
    sqlite3_stmt *ins_packet;
    sqlite3_stmt *ins_alert;
    sqlite3_stmt *upd_device;
    sqlite3_stmt *ins_device;
    sqlite3_stmt *upd_flow;
    sqlite3_stmt *ins_flow;
    sqlite3_stmt *ins_dns;

    pcap_t *pcap;
    pcap_t *mirror;
    int linktype;
    int mirror_linktype;
    int pcap_fd;
    int mirror_fd;
    int http_fd;

    struct ring_slot *ring_slots;
    unsigned ring_head;
    unsigned ring_count;
};

struct ids_state *ids_state_new(void);
void ids_state_free(struct ids_state *st);

int buf_init(struct buf *b, size_t cap);
void buf_free(struct buf *b);
void buf_clear(struct buf *b);
int buf_reserve(struct buf *b, size_t need);
int buf_append(struct buf *b, const void *src, size_t n);
int buf_printf(struct buf *b, const char *fmt, ...);
int json_escape_append(struct buf *b, const char *s);

int mac_equal(const uint8_t *a, const uint8_t *b);
int mac_is_zero(const uint8_t *mac);
int mac_is_local(const uint8_t *mac);
void mac_to_str(const uint8_t *mac, char *out, size_t out_len);
int parse_mac(const char *s, uint8_t *mac);
void ip_to_str(uint32_t ip, char *out, size_t out_len);
int parse_ip(const char *s, uint32_t *ip);
int ip_is_host(uint32_t ip);
void format_time(time_t t, char *out, size_t out_len);
void ids_copy_name(char *dst, size_t dst_len, const char *src);
uint32_t mac_key(const uint8_t *mac);
int sweep_hit(struct sweep_bucket *slots, int nslots, const uint8_t *mac,
              time_t now, int window_sec, int threshold);
int ids_in_learning(const struct ids_state *st, time_t now);
const char *alert_type_name(int type);

int db_open(struct ids_state *st);
void db_close(struct ids_state *st);
void db_log_packet(struct ids_state *st, time_t ts, const char *op,
                   const char *spa, const char *sha,
                   const char *tpa, const char *tha);
int db_save_device(struct ids_state *st, const struct device *d);
int db_load_devices(struct ids_state *st);
void db_log_dns(struct ids_state *st, time_t ts, uint32_t src, const char *qname);
void db_log_event(struct ids_state *st, time_t ts, uint32_t ip, const char *kind, const char *message);
void db_save_service(struct ids_state *st, const struct service_rec *svc);
void db_maintenance(struct ids_state *st, time_t now);
int db_scalar(struct ids_state *st, const char *sql);
void db_flush_flows(struct ids_state *st);

struct device *inventory_find(struct ids_state *st, uint32_t ip);
struct device *inventory_observe(struct ids_state *st, uint32_t ip,
                                 const uint8_t *mac, const char *hostname,
                                 time_t now, int *is_new, int *conflict);
void inventory_counts(const struct ids_state *st, time_t now, int *total, int *online);
void inventory_flush(struct ids_state *st);
int inventory_set_hostname_mac(struct ids_state *st, const uint8_t *mac,
                               const char *hostname, time_t now);
int inventory_set_watched(struct ids_state *st, uint32_t ip, int watched);
int inventory_add_service(struct ids_state *st, uint32_t ip, const uint8_t *mac,
                          const char *name, const char *stype, unsigned port,
                          time_t now, int log_event);

int alert_emit(struct ids_state *st, int type, uint32_t key, const char *msg, time_t ts);

void oui_lookup(const uint8_t mac[6], char *out, size_t out_len);
int oui_table_is_sorted(void);

int dns_read_name(const uint8_t *msg, size_t msg_len, size_t offset,
                  char *out, size_t out_len, size_t *next);
int dns_first_question(const uint8_t *msg, size_t msg_len, char *out, size_t out_len);
int dns_hostname(const uint8_t *msg, size_t msg_len, char *out, size_t out_len);

void arp_handle(struct ids_state *st, const struct frame_view *fv, time_t now);
int dhcp_parse(const uint8_t *p, size_t len, struct dhcp_msg *out);
void dhcp_handle(struct ids_state *st, const uint8_t *eth_src,
                 const struct ip_view *ip, const struct udp_view *udp, time_t now);
void mdns_handle(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                 const uint8_t *payload, size_t len, time_t now);
void flow_handle(struct ids_state *st, const struct ip_view *ip, time_t now);
void traffic_analyze(struct ids_state *st, const struct ip_view *ip, time_t now);

void presence_tick(struct ids_state *st, time_t now);
void presence_on_gateway_reply(struct ids_state *st, time_t now);
void presence_note_seen(struct ids_state *st, struct device *d, time_t now);
int presence_build_probe(uint8_t *out, size_t cap, const uint8_t src_mac[6], uint32_t tpa);
int read_iface_mac(const char *iface, uint8_t mac[6]);

void ssdp_handle(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                 const uint8_t *payload, size_t len, time_t now);

void ra_handle(struct ids_state *st, const struct frame_view *fv, time_t now);
void note_local_mac(struct ids_state *st, const uint8_t mac[6], time_t now);
void names_handle(struct ids_state *st, const uint8_t *eth_src, uint32_t src_ip,
                  const uint8_t *payload, size_t len, time_t now, int nbns);
int badname_load(struct ids_state *st, const char *path);
int badname_match(const struct ids_state *st, const char *qname);
int name_is_wpad(const char *qname);

int notify_set_url(struct ids_state *st, const char *url);
void notify_enqueue(struct ids_state *st, const char *type, const char *message, time_t ts);
void notify_drain(struct ids_state *st);

int frame_parse(int linktype, const uint8_t *frame, size_t caplen, struct frame_view *out);
int ipv4_parse(const uint8_t *p, size_t len, struct ip_view *out);
int udp_parse(const uint8_t *p, size_t len, struct udp_view *out);
int tcp_parse(const uint8_t *p, size_t len, struct tcp_view *out);
void ids_on_frame(struct ids_state *st, int linktype,
                  const uint8_t *frame, size_t caplen,
                  time_t ts_sec, uint32_t ts_usec,
                  int do_broadcast, int do_flows);

pcap_t *capture_open(const char *iface, const char *filter, int *linktype, char *err, size_t err_len);

int ring_init(struct ids_state *st);
void ring_free(struct ids_state *st);
void ring_push(struct ids_state *st, const uint8_t *frame, size_t caplen,
               time_t ts_sec, uint32_t ts_usec);
void ring_dump(struct ids_state *st, const char *type, time_t ts);

int http_listen(struct ids_state *st);
void http_close(struct ids_state *st);
void http_accept(struct ids_state *st);
int http_process(struct ids_state *st, const char *req, struct buf *resp);
int metrics_format(const struct ids_state *st, struct buf *b);

void ids_usage(const char *prog);
int cmd_devices(int argc, char **argv);
int cmd_watch(int argc, char **argv, int on);
int cmd_run(int argc, char **argv);

#endif
