# Tailscale Subnet Router & Tailscale Serve (`boron`)

`boron` serves as the homelab's primary Tailscale subnet router and hosts the tailnet-only HTTPS endpoint for Homepage.

## Prerequisites

1. **IP forwarding enabled** via `/etc/sysctl.d/99-tailscale.conf` (tracked in `hosts/boron/system/99-tailscale.conf`):
   ```bash
   sudo sysctl -p /etc/sysctl.d/99-tailscale.conf
   ```
2. **NPM bound strictly to `boron`'s LAN IP** (`${BORON_IP}:80/443/81` in `hosts/boron/nginx/docker-compose.yml`), keeping `boron`'s Tailscale interface `:443` free for Tailscale Serve.
3. **Public Homepage proxy disabled** in Nginx Proxy Manager (`homelab.<network.domain>` disabled; NPM `default-site: 444`).

## Join & Advertise LAN Subnet

On a fresh install (or DR rebuild), first delete any dead `boron` node in the Tailscale Admin Console so Tailscale assigns the exact `boron` MagicDNS hostname rather than `boron-1` (which would fail `HOMEPAGE_ALLOWED_HOSTS`).

```bash
# Resolve network.lan_subnet out-of-band or via ./scripts/secret get-ns network
sudo tailscale up --advertise-routes=<network.lan_subnet>
```

Then in the Tailscale Admin Console:
- Approve the advertised `<network.lan_subnet>` route.
- Disable key expiry for `boron`.

## Enable Tailnet-Only HTTPS for Homepage

Serve Homepage (`http://127.0.0.1:3000`) exclusively to tailnet peers over automatic Tailscale HTTPS (`https://boron.<network.tailnet_domain>`):

```bash
sudo tailscale serve --bg http://127.0.0.1:3000
```

Verify the active serve configuration (should show HTTPS `:443` proxying to `http://127.0.0.1:3000`, tailnet-only, no Funnel):

```bash
tailscale serve status
```
