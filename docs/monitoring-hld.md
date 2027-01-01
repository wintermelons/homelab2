# Homelab Monitoring, Logging & Alerting — High-Level Design (HLD)

**Status:** Implemented (Active on `boron`, `chlorine`, `fluorine`, `titanium`; `caffeine` externally probed, local agents deferred)  
**Date:** 2026-12-28 *(Updated 2026-12-31)*  
**Related Docs:** `docs/gitops-hld.md` | `topology.yaml`

---

## 1. Objectives & Design Principles

This document defines the monitoring, centralized logging, and alerting architecture for the 5-host homelab (`boron`, `chlorine`, `caffeine`, `fluorine`, `titanium`) and home edge (LAN gateway and public HTTPS ingress).

1. **`boron` as Central Brain & Agent Control Plane:** All monitoring consumers, time-series storage, log storage, dashboards, and alert routing run on `boron`. Its local HTTP APIs also serve as a queryable flight recorder for Antigravity agents investigating incidents.
2. **Single Unified Pipeline (Config-as-Code):** Use **Prometheus + Loki + Alertmanager + Grafana** with all targets, alert rules, and dashboards defined declaratively in YAML/JSON (`hosts/boron/monitoring/` in Git, deployed to `~/monitoring/` on `boron`). Avoid split alerting systems so cross-layer suppression works cleanly and agents can manage everything declaratively.
3. **Clear UX Separation:**
   - **Homepage (LAN / Tailscale dashboard):** 2-second health glance and service launcher (tailnet-only via `tailscale serve` + LAN `:3000`; public NPM proxy disabled with `default-site=444`).
   - **Private Discord Server (`#alerts`):** Consolidated mobile push notifications with plain-English copy, severity badges (`🔴` critical / `🟡` warning / `✅` resolved), embed colors, and per-severity repeat intervals.
   - **Grafana (LAN / Tailscale):** Service-domain drill-down dashboards pairing application metrics, host vitals, and synchronized container/kernel logs (anonymous read-only Viewer on LAN/Tailscale).
4. **Watch the Watchman:** Pair `boron` with an external dead-man's switch (**Healthchecks.io**) so power outages, ISP outages, or a hard freeze on `boron` itself still trigger a phone alert.
5. **Zero New WAN Exposure:** No monitoring UI or exporter port is exposed through Nginx Proxy Manager or the router (Homepage is likewise tailnet-only via `tailscale serve` + LAN `:3000`, with its public NPM proxy disabled and `default-site=444`). All dashboards are accessed over LAN or `boron`'s Tailscale tailnet/subnet route.
6. **Migration- & Growth-Ready:** Host-level agents work identically with or without Docker (`titanium`), and dashboards use labels so migrating media/storage from `chlorine` to `titanium`—or adding torrent clients and new game servers—requires minimal rework.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph External["External Cloud (Independent of Home Power/ISP)"]
        HC["Healthchecks.io (Dead-Man Switch)"]
        DISC["Private Discord Server (#alerts)"]
        HC -->|"Alert if heartbeat silent"| DISC
    end

    subgraph Boron["boron — Consumer Stack (~/monitoring)"]
        PROM["Prometheus (Metrics TSDB + Rule Engine)"]
        AM["Alertmanager (Grouping, Inhibition, Routing)"]
        LOKI["Loki (Centralized Log Store)"]
        GRAF["Grafana (Service Dashboards + Unified Metrics/Logs)"]
        BB["Blackbox Exporter (HTTP / TLS / ICMP Probes)"]
        JE["JSON Exporter (Valheim status.json)"]
        HP["Homepage (LAN :3000 / tailscale serve + Status Widgets)"]

        PROM -->|"Evaluated alerts"| AM
        LOKI -->|"Log-based alerts"| AM
        PROM -->|"Probes via"| BB
        PROM -->|"Scrapes JSON via"| JE
        GRAF -->|"PromQL"| PROM
        GRAF -->|"LogQL"| LOKI
        HP -.->|"Summary widget + links"| PROM
    end

    AM -->|"Webhook"| DISC
    AM -->|"Watchdog heartbeat (4m)"| HC

    subgraph LAN["LAN Producers"]
        RTR["LAN Gateway / Router (ICMP Ping)"]
        B_AGENT["boron self: node_exporter + Alloy + cAdvisor + SMART"]
        CHL["chlorine: node_exporter + Alloy + cAdvisor + Jellyfin + exportarr + NZBGet"]
        CAF["caffeine: ICMP/HTTP probes live; local agents + Frigate /api/metrics planned"]
        FLU["fluorine: node_exporter + Alloy + cAdvisor + Valheim :8080/status.json"]
        TIT["titanium (No Docker): node_exporter + Alloy + SMART"]
    end

    BB -.->|"Ping / HTTP / TLS"| RTR
    PROM -->|"Pull /metrics (LAN)"| B_AGENT
    PROM -->|"Pull /metrics (LAN)"| CHL
    PROM -->|"Pull /metrics (LAN)"| CAF
    PROM -->|"Pull /metrics (LAN)"| FLU
    PROM -->|"Pull /metrics (LAN)"| TIT
    JE -.->|"HTTP GET"| FLU

    B_AGENT -->|"Push logs"| LOKI
    CHL -->|"Push logs"| LOKI
    CAF -->|"Push logs"| LOKI
    FLU -->|"Push logs"| LOKI
    TIT -->|"Push logs"| LOKI
```

### Data Flow Patterns
- **Metrics (Pull):** Prometheus on `boron` scrapes each host/exporter over the LAN every **30 seconds** (configurable per job). A failed scrape immediately surfaces as `up == 0`.
- **Probes (Pull via Blackbox):** Prometheus instructs `blackbox-exporter` on `boron` to test ICMP reachability, HTTP endpoints, and Let's Encrypt TLS certificate expiration.
- **Logs (Push):** Native `grafana-alloy` services on fleet hosts stream `systemd`/`journald`/kernel logs (`dmesg`) and Docker container logs to Loki on `boron`. Off-box streaming preserves pre-crash kernel logs if a host hard-freezes.

---

## 3. Consumer Plane (`boron` — Docker Compose)

All central services live in `~/monitoring/docker-compose.yml` on `boron`, sharing an internal Docker bridge network and inheriting `boron`'s Docker log rotation (`max-size: 10m`, `max-file: 3`).

| Container | Role | LAN Port (boron) | Persistence & Retention | Est. Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **`prometheus`** | Time-series database, scraper, alert rule evaluator | `9090` (LAN/Tailscale) | Up to `70 GB` / `3y` retention | ~300–500 MB RAM |
| **`alertmanager`** | Alert deduplication, grouping, inhibition, Discord & Watchdog routing | `9093` (LAN/Tailscale) | `240h` (`10d`) nflog retention (supports `7d` repeat intervals) | ~30 MB RAM |
| **`grafana`** | Dashboards, unified Metrics + Logs exploration UI (LAN anonymous Viewer) | `3001` (LAN/Tailscale; `3000` is Homepage) | Provisioned YAML/JSON + SQLite state | ~150–250 MB RAM |
| **`loki`** | Label-indexed centralized log store + LogQL alert ruler | `3100` (LAN only, for Alloy push) | `365d` retention (~`30 GB` budget, compactor enabled) | ~200–400 MB RAM |
| **`blackbox-exporter`** | HTTP/HTTPS, TLS cert expiry, TCP, and ICMP probing | Internal Docker network | Stateless | ~20 MB RAM |
| **`json-exporter`** | Extracts Prometheus metrics from JSON APIs (e.g., Valheim `/status.json`) | Internal Docker network | Stateless | ~20 MB RAM |

> **Resource note:** Total consumer footprint on `boron` is roughly **~1–1.5 GB RAM** (out of 14 GiB usable) with a **~100 GB total disk budget** (`70 GB` cap for Prometheus + ~`30 GB` budget / `365d` retention for Loki out of 466 GiB), leaving ample headroom on the Intel N150.

---

## 4. Producer Plane (Per-Host & Per-Application Inventory)

### Host-Level Agents (Native `systemd` Services)
Running host agents natively rather than in Docker ensures direct `/proc`, `/sys`, hardware sensor, and `journald` access, works identically on non-Docker `titanium`, and stays alive even if `docker.service` crashes.

- **`node_exporter`** (port `9100`, all 5 hosts): CPU, RAM, load, filesystems, disk I/O, network, thermals, systemd unit states, plus **textfile collector** (`/var/lib/node_exporter/textfile_collector/*.prom`) for lightweight custom scripts:
  - `/var/run/reboot-required` presence & age (all 5 hosts)
  - SMART drive metrics via `smartctl` (NVMe wear, temperatures, reallocated sectors, UDMA CRC / USB errors)
  - Valheim latest backup age (`fluorine`)
  - Usenet provider & indexer expiration timestamps (`boron`, backed by `subscriptions.json`)
- **`grafana-alloy`** (all 5 hosts): Streams `systemd-journald` / kernel (`dmesg`) logs on all 5 hosts, plus Docker container logs on the 4 Docker hosts, tagged with `host`, `source`, and `container`.

### Per-Host Producer Matrix

| Host | Native `systemd` Agents | Container / App Exporters | Host-Specific Signals |
| :--- | :--- | :--- | :--- |
| **`boron`** | `node_exporter` (`:9100`), `grafana-alloy`, SMART + reboot + subscription textfiles | `cAdvisor` (`:9200`), self-scrape of Prometheus/Alertmanager/Grafana/Loki | SATA SSD (`/dev/sda`) SMART, watch kernel logs for Linux 7.0 SATA LPM ATA link resets, NPM/Tailscale/DDNS health |
| **`chlorine`** | `node_exporter` (`:9100`), `grafana-alloy`, SMART + reboot textfiles | `cAdvisor` (`:9200`), Jellyfin native `/metrics` + `jellyfin_exporter` (`:9594`), `exportarr` (Radarr, Sonarr, Prowlarr, Bazarr), `nzbget-exporter` | `/hdd` usage & fill-rate prediction, active Jellyfin streams/transcodes/users, `*arr` health warnings & download queues, future torrent exporter slot |
| **`caffeine`** | `node_exporter` (`:9100`), `grafana-alloy`, SMART + reboot textfiles *(deferred for interactive `sudo`; currently monitored via ICMP + HTTP `:8971` probes)* | `cAdvisor` (`:9200`), **Frigate native `/api/metrics`** (expose internal `:5000` on LAN to `boron`) *(planned with local agent install)* | Per-camera FPS & skipped frames, Intel iGPU inference latency, temps & wear on 2 DRAM-less NVMe SSDs + 12 TB USB WD Purple Pro, off-box kernel logs (`i915` / USB disconnect) |
| **`fluorine`** | `node_exporter` (`:9100`), `grafana-alloy`, SMART + reboot + Valheim backup-age textfiles | `cAdvisor` (`:9200`); Valheim `:8080/status.json` scraped remotely by `boron`'s `json-exporter` | Active & historical Valheim player count, server online/error state, 6-hour backup freshness, container RAM trends |
| **`titanium`** | `node_exporter` (`:9100`), `grafana-alloy`, SMART + reboot textfiles | None (non-Docker host) | Ready to absorb Media/Storage metrics & dashboards seamlessly when services migrate from `chlorine` |
| **Router & Edge** | None | Probed by `boron`'s `blackbox-exporter` | Gateway ICMP ping, LAN Homepage HTTP probe (`:3000`; tailnet-only via `tailscale serve`, public NPM proxy disabled with `default-site=444`), and HTTPS `200` + latency + Let's Encrypt cert expiry for public ingress (`Jellyfin`) |

> **Port selection note:** Port `9200` is chosen for `cAdvisor` across the 4 Docker hosts to avoid conflicts with existing ports (`8080` on `fluorine`, `8096`/`7878`/`8989`/`6767`/`6789`/`9696` on `chlorine`, `80`/`443`/`81`/`3000` on `boron`, `8971`/`8554`/`8555`/`5000` on `caffeine`).

---

## 5. Dashboards & Homepage Integration

### Homepage — 2-Second Glance
- Served strictly on LAN (`:3000`) and tailnet-only HTTPS (`tailscale serve`); public NPM proxy disabled (`default-site=444`).
- Native `siteMonitor` HTTP status indicators on service tiles in `~/homepage/config/services.yaml`.
- Compact **Monitoring** group/widget backed by Prometheus (`Hosts Up`, `Active Alerts`) with direct LAN/Tailscale links to Grafana (`boron:3001`) and Alertmanager (`boron:9093`).

### Grafana Dashboards — Service-Domain Drill-Downs
Every service dashboard follows a consistent 3-tier layout: **Top KPI Stat Cards** → **Application & System Graphs (Prometheus)** → **Synchronized Live Log Panel (Loki)** that automatically narrows to any time range highlighted on a graph.

1. **Homelab Fleet & Infrastructure Overview**
   - *Metrics:* All 5 hosts up/down, uptime, CPU/RAM/disk %, temps, SMART wear/errors, `/var/run/reboot-required` badge, router ping, TLS cert days remaining, active Alertmanager alerts.
   - *Logs:* Cross-host `error`/`crit` kernel and systemd log stream.
2. **Media (`Jellyfin`)**
   - *Metrics:* Active streams, active users, direct-play vs. transcode breakdown, library counts (movies/episodes), host CPU/RAM/disk I/O & network throughput (filtered by variable/label so `chlorine` → `titanium` migration is seamless).
   - *Logs:* `{container="jellyfin"}` synchronized to selected timeframe.
3. **Download Stack (`*arr` + NZBGet + Future Torrents)**
   - *Metrics:* Radarr/Sonarr/Prowlarr/Bazarr queues, monitored/missing counts, indexer status, `*arr` health check warnings, NZBGet download speed/remaining MB/server errors, host `/hdd` free space & write I/O. Dedicated extensible row for future torrent client (`qbittorrent-exporter`).
   - *Logs:* `{container=~"radarr|sonarr|prowlarr|bazarr|nzbget|recyclarr"}`.
4. **NVR & Cameras (`Frigate`)**
   - *Metrics:* Per-camera FPS, detection FPS, skipped FPS, Intel iGPU inference latency (ms), object detection counts, `caffeine` CPU/RAM/temps, `/mnt/nvr_cache` & `/mnt/nvr_storage` disk I/O and SMART wear.
   - *Logs:* `{host="caffeine", container="frigate"}` + `{host="caffeine", source="kernel"}`.
5. **Gaming (`Valheim` + Future Game Servers)**
   - *Metrics:* Live & historical active Valheim player count, server online/error status, hours since last world backup, `fluorine` CPU/RAM/network & container memory trend. Designed to add rows/panels for future game servers.
   - *Logs:* `{host="fluorine", container="valheim"}`.

---

## 6. Alerting Strategy & Dead-Man's Switch

### Notification Channel: Private Discord Server (`#alerts`)
A dedicated, invite-free private Discord server receives all alert traffic in a single **`#alerts`** channel (critical alerts, warnings, and Healthchecks.io dead-man's switch alerts were consolidated into `#alerts` for simplicity).

- **Readability & Visual Triage:** Alertmanager uses its native Discord receiver with plain-English titles, status/severity badges (`🔴` Critical / `🟡` Warning / `✅` Resolved), distinct `RESOLVED` formatting, Pacific local timestamps, and context-aware Grafana/Alertmanager links.
- **Per-Severity / Per-Rule Repeat Intervals:** `critical: 2h`, `warning: 12h`, `maintenance: 24h`, and `HostRebootRequired: 7d` (backed by Alertmanager `--data.retention=240h` so 7-day repeat timers are not pruned early).

### Alert Catalog (With Debounce Windows to Prevent Noise)

| Severity | Alert Condition | Debounce (`for`) | Source |
| :--- | :--- | :--- | :--- |
| **Critical** | **Dead-Man's Switch Silent** (`boron`, power, or ISP down) | `10m` grace | Healthchecks.io (via AM Watchdog) |
| **Critical** | **Host Unreachable** (`up{job="node"} == 0` or `caffeine` ICMP probe down) | `2m` | Prometheus (`node_exporter` / `blackbox-exporter`) |
| **Critical** | **Gateway Unreachable** (LAN router ICMP probe down) | `2m` | Prometheus (`blackbox-exporter`) |
| **Critical** | **Public Ingress Down** (public HTTPS Jellyfin endpoint != 200) | `2m` | Prometheus (`blackbox-exporter`) |
| **Critical** | **Frigate UI Down** (`caffeine` NVR HTTP probe down) | `2m` | Prometheus (`blackbox-exporter`) |
| **Critical** | **Disk Critically Full** (`>95%` or `predict_linear` full in `<12h`) | `5m` | Prometheus (`node_exporter`) |
| **Critical** | **SMART Drive Failing** (overall health fail or bad sectors increasing) | `0m` | Prometheus (SMART textfile) |
| **Critical** | **Frigate Camera Frozen** (`frigate_camera_fps == 0` while Frigate up) | `5m` | Prometheus (Frigate) |
| **Critical** | **Valheim Server Down / Error** (`error != null` or scrape down) | `5m` | Prometheus (`json-exporter`) |
| **Critical** | **Severe Kernel Error** (`i915` forcewake/hang, USB disconnect on `caffeine`, ATA link reset on `boron`) | Immediate | Loki Ruler |
| **Warning** | **Disk Filling Up** (`>85%` or `predict_linear` full in `<72h`) | `15m` | Prometheus (`node_exporter`) |
| **Warning** | **TLS Certificate Expiring Soon** (`<14 days` remaining) | `1h` | Prometheus (`blackbox-exporter`) |
| **Warning** | **Host Reboot Required** (`/var/run/reboot-required` present `>7 days`, repeats `7d`) | `1h` | Prometheus (textfile) |
| **Warning** | **`*arr` Health Warning** (e.g., indexer VIP expired, download client issue) | `15m` | Prometheus (`exportarr`) |
| **Warning** | **Valheim Backup Stale** (latest backup older than `8 hours`) | `15m` | Prometheus (textfile) |
| **Warning** | **Usenet / Indexer Subscription Expiring** (`<30 days` remaining) | `1h` | Prometheus (textfile) |
| **Warning** | **Sustained High Temp / CPU / RAM** (drive `>60°C`, CPU/hwmon `>75°C`, CPU `>90%`, or RAM `>90%`) | `15m` | Prometheus (`node_exporter` / SMART textfile) |

### Alertmanager Inhibition Rules (Preventing Alert Storms)
- **`HostDown` inhibits everything on that host:** If `chlorine` goes offline, Alertmanager suppresses Jellyfin, `*arr`, `cAdvisor`, and HTTP probe alerts for `chlorine` and sends **one** `#alerts` notification.
- **`Critical` inhibits `Warning`** for the same alert family & host/filesystem (e.g., a `96%` disk alert suppresses the `85%` warning).

### External Dead-Man's Switch (`Healthchecks.io`)
1. Prometheus runs an always-firing `Watchdog` alert rule.
2. Alertmanager sends a heartbeat every **4 minutes** (`group_interval: 4m`, `repeat_interval: 4m`) to a Healthchecks.io ping URL.
3. Healthchecks.io is configured with a `5m` period and `10m` grace window. If `boron` freezes, loses power, or the home ISP drops, Healthchecks.io fires directly to Discord `#alerts` (and optional email).
4. Optional bonus: Add an external HTTPS check on the public Jellyfin `/health` endpoint to verify WAN ingress from outside the home network.

---

## 7. Security, Agent Operations & Backup Readiness

- **Network Boundary:** Exporter ports (`9100`, `9200`, app metrics) and Loki (`3100`) are LAN-only (isolated behind router NAT; host firewall rules restrict scrape ports solely to `boron` and Loki `3100` solely to the LAN subnet).
- **Secrets Hygiene:** Discord webhook URLs, Healthchecks ping URLs, Grafana admin credentials, and Jellyfin/`*arr` API keys are stored encrypted in `secrets.sops.yaml` (SOPS + `age`, see `docs/gitops-hld.md`) and injected at runtime via mode-`600` `.env` files / Docker Compose secrets (`webhook_url_file`, `url_file`) — never hardcoded into configs, dashboards, or docs.
- **Agent Forensics API:** Antigravity agents running on `boron` can query `http://127.0.0.1:9090/api/v1/query_range` (Prometheus) and `http://127.0.0.1:3100/loki/api/v1/query_range` (Loki) directly to correlate host metrics, app behavior, and historical logs during troubleshooting.
- **GitOps & Backup Readiness:** Declarative Compose files, Prometheus/Loki/Alertmanager YAML configs, and provisioned Grafana dashboard JSON are versioned in Git (`hosts/boron/monitoring/`) and deployed to `~/monitoring/`, keeping recovery fast while TSDB/log data stays outside Git.

---

## 8. Implementation Status & Next Steps

- **Completed (`boron`, `chlorine`, `fluorine`, `titanium`):**
  1. Consumer stack live on `boron` (`prometheus`, `alertmanager`, `loki`, `grafana`, `blackbox-exporter`, `json-exporter`, `cadvisor`).
  2. Native `node_exporter` + `grafana-alloy` + SMART/reboot/backup/subscription textfile collectors deployed on 4 hosts; `cAdvisor` on 3 Docker hosts; `jellyfin-exporter`, `exportarr`, `nzbget-exporter` on `chlorine`; Valheim `json-exporter` scraping on `fluorine`.
  3. Live Discord `#alerts` notifications (consolidated, plain-English templates) and Healthchecks.io `Watchdog` (`4m` heartbeat) verified end-to-end.
  4. All 5 service-domain Grafana dashboards provisioned and Homepage status widgets wired; `caffeine` externally monitored via ICMP + HTTP `:8971` probes.
- **Remaining Follow-Ups:**
  - Install native agents (`node_exporter`, `grafana-alloy`, SMART textfile), `cAdvisor`, and Frigate `/api/metrics` scrape on `caffeine` during an interactive `sudo` session.
  - Implement periodic safe alert-verification drills (Watchdog timeout, timed `node_exporter` stop for `HostDown` + inhibition, synthetic SMART/disk alerts).
  - Restrict host scrape ports via `ufw` once physically on LAN.
