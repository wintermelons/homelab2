# Jellyfin Runtime Configuration Notes (`chlorine`)

Jellyfin stores stateful databases, metadata, and XML settings under `~/jellyfin/config/` (kept out of Git). When provisioning a fresh Jellyfin instance without restoring stateful backups, apply the following settings via the Jellyfin Admin Dashboard (or XML config files) and restart the container:

## 1. Reverse Proxy Trust (`KnownProxies`)
- **File:** `~/jellyfin/config/config/network.xml`
- **Dashboard path:** *Administration -> Dashboard -> Networking -> Known proxies*
- **Setting:** Add `boron`'s LAN IP (`hosts.boron.lan_ip` in `secrets.sops.yaml`) under `<KnownProxies>`:
  ```xml
  <KnownProxies>
    <string><hosts.boron.lan_ip></string>
  </KnownProxies>
  ```
- **Purpose:** Allows Jellyfin to trust `X-Forwarded-For` headers from Nginx Proxy Manager on `boron` so client remote IPs and local/remote network classification work accurately.

## 2. Prometheus Native Metrics (`EnableMetrics`)
- **File:** `~/jellyfin/config/config/system.xml`
- **Setting:** Set `<EnableMetrics>true</EnableMetrics>`.
- **Purpose:** Exposes native Prometheus metrics at `http://chlorine:8096/metrics` (scraped by Prometheus on `boron`, complementing `jellyfin-exporter` on port `9594`).

## 3. Exporter API Key (Bare DR Rebuild Only)
- If rebuilding without restoring `~/jellyfin/config/`, create an API key for `jellyfin-exporter` under *Dashboard -> API Keys* and update `media.jellyfin_exporter_api_key` in `secrets.sops.yaml` via `./scripts/secret set media.jellyfin_exporter_api_key`.
