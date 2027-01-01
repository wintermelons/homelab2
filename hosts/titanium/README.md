# `titanium` Host Notes

`titanium` is a general-purpose **non-Docker** Ubuntu 26.04.1 LTS host (`America/Los_Angeles`, Ethernet interface `enp6s0`). It has no local Docker engine or Compose stacks, and Tailscale is not installed (remote access routes through `boron`'s LAN subnet router).

## Inherited Declarative Configuration

All managed files on `titanium` are shared across the fleet via `deploy-manifest.yaml` under the `titanium.system` service:

- **Grafana Alloy (host-only log shipper):**
  - `common/alloy/config-host.alloy` -> `/etc/alloy/config.alloy` (collects `systemd-journald` and kernel logs only, without Docker socket discovery, forwarding to Loki on `boron:3100`).
  - `common/systemd/alloy-env.conf` -> `/etc/systemd/system/alloy.service.d/env.conf` (loads `LOKI_URL` from root-owned mode-`0600` `/etc/alloy/alloy.env`, rendered at deploy time from `secrets.sops.yaml`).
- **Prometheus Node Exporter & Textfile Collector:**
  - `common/systemd/prometheus-node-exporter.default` -> `/etc/default/prometheus-node-exporter` (exposes host metrics on `9100/tcp`, scraped by Prometheus on `boron`).
  - `common/systemd/node-textfile-collector.service` & `node-textfile-collector.timer` -> `/etc/systemd/system/` (runs every 5 minutes).
  - `common/systemd/collect-node-textfiles.py` -> `/usr/local/bin/collect-node-textfiles.py` (publishes SMART health via `smartmontools` and `reboot-required` status to `/var/lib/node_exporter/textfile_collector`).
