# Host Hardening & Setup Notes (`boron`)

Baseline OS configuration for `boron` (Ubuntu 26.04.1 LTS, Beelink MINI S13, primary admin user `david` UID `1000`, timezone `America/Los_Angeles`).

## Sleep & Suspend Targets

Mask all system sleep targets so `boron` never suspends or hibernates:

```bash
sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target
```

Verify:

```bash
systemctl is-enabled sleep.target suspend.target hibernate.target hybrid-sleep.target
# Expected: masked (4x)
```

## Docker Logging

`/etc/docker/daemon.json` (tracked in `hosts/boron/system/docker-daemon.json`) configures `json-file` log rotation (`max-size: 10m`, `max-file: 3`) to prevent container logs from filling the root filesystem.

## SMART Drive Monitoring

Install and enable `smartmontools` to monitor the SATA SSD (`/dev/sda`) and supply metrics to the shared `node-textfile-collector.timer`:

```bash
sudo apt-get install -y smartmontools
sudo systemctl enable --now smartmontools
```

## Native Monitoring & Log Agents

Managed via `common/alloy/` and `common/systemd/` in `deploy-manifest.yaml`:

- `prometheus-node-exporter` (`:9100`, textfile collector directory `/var/lib/node_exporter/textfile_collector`).
- `node-textfile-collector.timer` (5-minute cadence collecting SMART health, reboot-required state, and Usenet/indexer subscription expirations from `~/monitoring/subscriptions.json`).
- `alloy` (ships `systemd-journald`, kernel, and Docker container logs to Loki; ensure user `alloy` is in groups `adm`, `systemd-journal`, and `docker`).

## Monitoring Stack DR Note (`alertmanager_data`)

Alertmanager runs as `user: "1000:1000"` so it can read mode-`0400` secret mounts (`uid: "1000"`, `gid: "1000"`). On a fresh host or recreated Docker volume, ensure the `monitoring_alertmanager_data` volume mountpoint is owned by `1000:1000` before starting the monitoring stack.

## Firewall & Exposure

- `ufw` is inactive; WAN isolation relies on the router NAT and port-forwarding table documented in `topology.yaml` (only TCP `80`/`443` forwarded to `boron`'s LAN IP for Nginx Proxy Manager, with only `jellyfin` enabled publicly and `default-site: 444`).
- Monitoring UIs (`:3001`, `:9090`, `:9093`, `:3100`), NPM Admin (`:81`), and Homepage (`:3000` + Tailscale Serve) have zero WAN exposure.
