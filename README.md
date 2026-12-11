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

Useful series: `ids_up`, `ids_devices`, `ids_devices_online`, `ids_packets_total`, `ids_pcap_drops_total`, `ids_learning`, and `ids_alerts_total` labeled by `type`.
