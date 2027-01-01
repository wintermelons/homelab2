# homelab

Declarative GitOps repository for a 5-host Linux homelab, combining **public, env-native configurations** with a **SOPS + `age` encrypted secret vault** and automated leak-prevention guardrails.

Public structure lives in Git (host roles, hardware specs, pinned Docker Compose stacks, Prometheus/Loki/Alertmanager/Grafana monitoring configs, systemd units, and architecture docs); all private values—credentials, API keys, webhooks, domains, Tailscale tailnet names, LAN/Tailscale IPs, and MAC addresses—are encrypted in [`secrets.sops.yaml`](secrets.sops.yaml) and referenced via `secret_ref` pointers in [`topology.yaml`](topology.yaml).

---

## Fleet Overview

Edge connectivity is handled by a **TP-Link Archer AX55 v1** router (NAT, DHCP reservations, and port forwarding: TCP `80`/`443` to `boron` for public Jellyfin HTTPS ingress, UDP `2456–2457` to `fluorine` for Valheim). All administrative, monitoring, dashboard, and NVR interfaces remain private over LAN or Tailscale.

| Host | OS | Hardware | Role & Key Services |
| :--- | :--- | :--- | :--- |
| **`boron`** | Ubuntu 26.04.1 LTS | Beelink MINI S13 — Intel N150 (4C/4T), 16 GB DDR4, 512 GB SATA SSD, GbE | **Control Plane, Edge Ingress, Dashboard, Monitoring & Tailscale Subnet Router** — Nginx Proxy Manager (LAN-bound), Homepage (tailnet-only via Tailscale Serve), Cloudflare DDNS (`favonia/cloudflare-ddns`), Prometheus, Alertmanager, Loki, Grafana, Blackbox/JSON Exporters, cAdvisor; native `node_exporter` + Alloy |
| **`chlorine`** | Ubuntu 24.04.5 LTS | Dedicated media & storage server (`/hdd` media array) | **Media & Storage** — Jellyfin, Radarr, Sonarr, Bazarr, Prowlarr, NZBGet, Recyclarr, cAdvisor, Exportarr, NZBGet & Jellyfin Exporters; native `node_exporter` + Alloy |
| **`fluorine`** | Ubuntu 26.04.1 LTS | General compute / game server host | **Compute & Game Servers** — Valheim dedicated server (BepInEx serverside-only QoL mods, direct UDP `2456–2457`), cAdvisor; native `node_exporter` + Alloy |
| **`caffeine`** | Ubuntu 24.04.3 LTS | Beelink EQi12 — Intel Core i3-1220P (10C/12T), Intel UHD Graphics, 16 GB RAM, 512 GB + 1 TB NVMe SSDs, 12 TB WD Purple Pro, dual GbE (LAN + PoE) | **NVR & Cameras** — Frigate NVR (tailnet-only via Tailscale Serve; externally probed from `boron`, local agents deferred) |
| **`titanium`** | Ubuntu 26.04.1 LTS | General non-Docker host | **General / Non-Docker** — Native `node_exporter` + host-only Alloy (no Docker installed) |

---

## Architecture Highlights

- **Env-Native Static Configs (Zero Config Templates):** Every checked-in config file is the real, directly runnable config—no `.tmpl` files or config-rendering scripts. Runtime secrets are injected solely via mode-`0600` `.env` files (and `/etc/alloy/alloy.env`) rendered **outside** the repository, paired with per-service Compose `environment:` allowlists, `extra_hosts:`, `secrets: { environment: ... }`, `configs: { content: ... }`, and native `!env_var` / `webhook_url_file` support.
- **SOPS + `age` Encrypted Vault:** [`secrets.sops.yaml`](secrets.sops.yaml) stores plaintext neutral keys with AES-256-GCM encrypted values wrapped by a single `age` public recipient in [`.sops.yaml`](.sops.yaml). The `age` private key stays strictly outside the repository (`~/.config/sops/age/keys.txt`, mode `0600`) with an offline/password-manager recovery backup.
- **Zero-Stdout Secret CLI ([`scripts/secret`](scripts/secret)):** Agent-safe wrapper over SOPS supporting `keys`, `exists`, allowlisted non-credential `get-ns`, in-memory `exec --env ... -- <cmd>` injection, and stdin-driven `set` so raw credentials never enter stdout, shell history, or process `argv`.
- **Multi-Layer Leak Prevention ([`scripts/check-leaks.py`](scripts/check-leaks.py) + `gitleaks` + [`.githooks/`](.githooks)):** Tracked `commit-msg`, `pre-commit`, and `pre-push` hooks combine a fail-closed, vault-aware mechanical scanner (auditing SOPS MAC integrity and scanning 100% of tracked/non-ignored files and commit messages against every vaulted value and encrypted denylist) with `gitleaks` for generic token detection across staged diffs and push ranges.
- **Tmpfs-Validated Deploy Pipeline ([`scripts/deploy.py`](scripts/deploy.py) & [`deploy-manifest.yaml`](deploy-manifest.yaml)):** Stages configs and rendered `.env` files in verified RAM-backed `tmpfs` (`umask 077`, exclusive `flock`), validates with `docker compose config --quiet`, PyYAML (`!env_var`), `alloy validate`, `promtool`, and `amtool`, then performs explicit per-file sync (protecting co-located stateful data) with a per-file reload/recreate matrix and an active-player guard for Valheim.
- **Pinned Container Images:** Every container image across the fleet is pinned to an exact SemVer tag, commit SHA, or immutable digest (never `:latest` or `:stable`) for deterministic rollbacks via `git revert`.

---

## Repository Layout

```text
.
├── .githooks/              # Tracked commit-msg, pre-commit, and pre-push leak-prevention hooks
├── .sops.yaml              # SOPS encryption rules (public age recipient only)
├── common/                 # Shared Docker Compose defaults, Alloy configs, and systemd units
├── deploy-manifest.yaml    # Declarative file sync, .env specs, ownership/modes, and reload matrix
├── docs/                   # Public architecture HLDs (GitOps & Monitoring)
├── hosts/                  # Per-host Compose stacks, configs, and OS/hardware notes
│   ├── boron/
│   ├── caffeine/
│   ├── chlorine/
│   ├── fluorine/
│   └── titanium/
├── scripts/                # secret, check-leaks.py, deploy.py
├── secrets.sops.yaml       # SOPS + age encrypted key-value vault
├── tests/                  # Unit tests for secret, check-leaks.py, and deploy.py
└── topology.yaml           # Public fleet inventory & metadata (with secret_ref pointers)
```

---

## Quick-Start Commands

Enable the tracked Git hooks once after cloning:

```bash
git config core.hooksPath .githooks
```

### Secrets (`scripts/secret`)

```bash
./scripts/secret keys                                           # List all vault key paths (no decryption)
./scripts/secret exists network.domain                          # Exit 0/1 without printing value
./scripts/secret get-ns network                                 # JSON lookup for allowlisted non-credential namespaces
./scripts/secret exec --env TOKEN=cloudflare.api_token -- <cmd> # Inject secret into child env (zero stdout)
./scripts/secret set <dot.path>                                 # Update value from stdin (in-memory re-encryption)
./scripts/secret edit                                           # Interactive SOPS editor for humans
```

### Leak Scanning & Unit Tests

```bash
./scripts/check-leaks.py                                        # Vault-aware leak scan + fail-closed SOPS MAC audit
gitleaks git --redact --no-banner                               # Full Git history generic secret scan
gitleaks dir --redact --no-banner                               # Working tree generic secret scan
python3 -m unittest discover -s tests -v                        # Run all script & hook unit tests
```

### Deploy Pipeline (`scripts/deploy.py`)

```bash
./scripts/deploy.py --host all --check                          # Read-only redacted content drift check
./scripts/deploy.py --host boron --service monitoring --validate # Stage in tmpfs & run all validators (no writes)
./scripts/deploy.py --host boron --service monitoring --apply   # Lock -> validate -> atomic sync -> targeted reload
```

---

## Documentation

- [**`topology.yaml`**](topology.yaml) — Authoritative public fleet inventory (hosts, hardware, ports, pinned containers, router/ingress config, and `secret_ref` mappings).
- [**`docs/gitops-hld.md`**](docs/gitops-hld.md) — GitOps, SOPS + `age` vault, env-native architecture, leak prevention, deploy pipeline, and disaster recovery runbooks.
- [**`docs/monitoring-hld.md`**](docs/monitoring-hld.md) — Centralized Prometheus, Loki, Alertmanager, Grafana, Alloy, Discord alerting, and Healthchecks.io watchdog architecture.
