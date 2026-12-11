# Intrusion detection for a local network

Always-on watcher for a Next Thing CHIP (Debian, `arm-linux-gnueabihf`). It keeps a device list, raises loud alerts for ARP spoofing, rogue DHCP, sweeps, and (when a mirror port is attached) unicast scans and DNS questions, and serves a local dashboard plus a Prometheus metrics endpoint.

On WiFi in client mode the CHIP sees broadcasts (ARP, DHCP, mDNS) and its own traffic. That is enough for inventory, man-in-the-middle ARP, and rogue DHCP. Other devices' TCP and UDP show up only when the capture interface is inline or plugged into a switch mirror port (`-m`).

False positives are expected. Detectors fire, then cool down for 60 seconds per type and address so the NAND does not fill up.

## Build

Host packages for a cross build:

```sh
sudo apt install gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf
sudo dpkg --add-architecture armhf
sudo apt update
sudo apt install libpcap-dev:armhf libsqlite3-dev:armhf
```

Host packages to compile and test on this machine:

```sh
sudo apt install gcc libpcap-dev libsqlite3-dev
```

```sh
make            # dynamic armhf binary: idsd
make static     # static armhf binary: idsd.static (use this for scp)
make native     # host binary
make test       # detector and parser tests on the host
make scp HOST=chip@192.168.1.50
```

`make scp` copies `idsd.static`, `debian/ids.service`, and `dashboard/` to the CHIP and prints the install commands. The daemon runs as root because packet capture needs raw sockets. The unit file is `ids.service`.

```sh
sudo mv /tmp/idsd /usr/local/bin/idsd && sudo chmod 755 /usr/local/bin/idsd
sudo mkdir -p /var/lib/ids/rings /usr/local/share/ids
sudo rm -rf /usr/local/share/ids/dashboard && sudo mv /tmp/ids-dashboard /usr/local/share/ids/dashboard
sudo mv /tmp/ids.service /etc/systemd/system/ids.service
sudo systemctl daemon-reload && sudo systemctl enable --now ids.service
```

Logs go to stderr, so `journalctl -u ids` shows alerts and a one-minute heartbeat. Packet and DNS rows older than a day (and beyond a fixed row cap) are deleted. Device and alert rows stay. Delete `/var/lib/ids/ids.db` to learn the network again.

## Run

```text
idsd [options]
idsd devices [-d dbpath]
idsd watch [-d dbpath] ip
idsd unwatch [-d dbpath] ip
```

| Flag | Meaning |
| --- | --- |
| `-i iface` | Capture interface, default `wlan0` |
| `-m iface` | Second interface for unicast flows, or the same name when that NIC is the mirror/inline port |
| `-d path` | SQLite database, default `/var/lib/ids/ids.db` |
| `-t seconds` | Baseline window used only when the database has no devices yet (default 60) |
| `-G ip` | Gateway IP |
| `-g mac` | Gateway MAC |
| `-b addr` | HTTP bind address, default `0.0.0.0` |
| `-p port` | HTTP port, default `8080` (`0` disables it) |
| `-T token` | Require `X-Ids-Token` or `Authorization: Bearer` on `/api` and `/metrics` |
| `-w dir` | Dashboard files |
| `-r dir` | Directory for alert pcap rings |
| `-N url` | POST each alert as JSON to `http://host:port/path` |
| `-D ip` | Dark address. Any ARP who-has for it alerts |
| `-B path` | DNS names to alert on, one per line |

`idsd devices` prints IP, MAC, vendor, hostname, first seen, last seen, and online or offline (offline after 5 minutes of silence). A loaded database is the baseline: a restart does not re-learn an attacker, and a new IP alerts immediately. MAC conflicts alert even during the first learn window. The trusted MAC stays put when a second MAC shows up.

Open `http://<chip>:8080/` for the dashboard. If you set `-T`, open `http://<chip>:8080/?token=...` so the page can send the header.

## What it alerts on

- `MAC_CONFLICT` — a second MAC for an IP, including during learning, or an Ethernet source that does not match the ARP sender
- `GATEWAY_CLAIM` — someone answers for the gateway IP with a different MAC
- `GRAT_ARP` — gratuitous ARP after the baseline, or during learning when it conflicts
- `UNSOLICITED_REPLY` — an ARP reply for an IP nobody asked about in the last few seconds
- `NEW_DEVICE` — an IP that was not in the baseline
- `ROGUE_DHCP` — a DHCP offer or ack from a MAC that is not the gateway, or a second DHCP server
- `ARP_SWEEP` / `DHCP_SWEEP` — many who-has requests, or many DHCP discovers, from one MAC
- `SYN_SCAN` — many ports or many hosts from one source on the mirror interface
- `NEW_LISTENER` — a host sends a SYN-ACK for a service not seen during the learn window
- `DNS_QUERY` — a DNS question on the mirror interface (every name is stored; the alert itself cools down per client)
- `SYN_FLOOD` — a TCP flow of SYN packets faster than 100 per second
- `PORT_SCAN` — a TCP flow of small packets (under 100 bytes) faster than 50 per second
- `ANOMALY` — packet size, packet rate, or byte rate is far from the first 30 quiet TCP samples on the mirror path
- `GATEWAY_DOWN` / `GATEWAY_UP` — the gateway IP from `-G` missed two ARP probes, or answered again
- `DEVICE_OFFLINE` / `DEVICE_ONLINE` — a device marked with `idsd watch` went quiet for 15 minutes, or was seen again
- `IPV6_RA` — an IPv6 router advertisement from a new MAC, or a second router during learning
- `NAME_REPLY` — an LLMNR or NetBIOS reply with no recent question, or a second host answering the same name
- `WPAD` — DHCP option 252 from a server that is not the gateway, or a lookup/answer for the name `wpad`
- `DARK_PROBE` — ARP who-has for `-D`, or for an address that has never been in the inventory (the gateway is ignored)
- `MAC_BURST` — five or more new locally administered MACs in a minute
- `UPNP` — an SSDP announcement offering WAN port mapping
- `BAD_DNS` — a DNS question on the mirror path matches `-B`
- `CLEARTEXT` — a new host is reached on ftp, telnet, or http after the learn window (mirror path)
- `SERVICE_CONFLICT` — a second host announces an mDNS or SSDP name already bound to someone else

mDNS service records (`PTR` and `SRV`) and SSDP announcements (UDP 1900) are stored on the device as a short service list. Hostnames still ignore names that start with `_`. The dashboard and `GET /api/devices` show those services. `GET /api/history` lists presence, hostname, and service changes for seven days.

`-N` posts `{"type","message","ts"}` to a plain HTTP endpoint. Run ntfy or a Home Assistant webhook on the machine that scrapes Grafana, and point `-N` at that host's IPv4 address. The CHIP does not speak TLS. A full queue or a refused connection is logged once and capture continues.

```sh
idsd -i wlan0 -G 192.168.1.1 -N http://192.168.1.10:8081/ids
```

On the Grafana host, ntfy can take that post:

```sh
docker run -p 8081:80 binwiederhier/ntfy serve
```

Publish to a topic by using the topic as the path, for example `http://192.168.1.10:8081/ids`.

The mirror path stores header-only flows (addresses, ports, protocol, bytes, timestamps), not payloads. Each alert also writes a few seconds of frames from a fixed RAM ring to `/var/lib/ids/rings/`. The directory keeps a capped number of those files.

## Grafana

Do not run Grafana or Prometheus on the CHIP. Scrape it from another machine. With no token:

```yaml
scrape_configs:
  - job_name: chip-ids
    static_configs:
      - targets: ['192.168.1.50:8080']
    metrics_path: /metrics
```

With `-T`, Prometheus can send the bearer token and the daemon accepts `Authorization: Bearer`:

```yaml
scrape_configs:
  - job_name: chip-ids
    bearer_token: your-token
    static_configs:
      - targets: ['192.168.1.50:8080']
    metrics_path: /metrics
```

Useful series: `ids_up`, `ids_devices`, `ids_devices_online`, `ids_packets_total`, `ids_pcap_drops_total`, `ids_learning`, `ids_alerts_total` labeled by `type`, `ids_gateway_up` when `-G` is set, `ids_device_up` for watched devices, and `ids_notify_failures_total`.
