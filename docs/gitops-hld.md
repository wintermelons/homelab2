# Homelab GitOps & Encrypted Secrets — High-Level Design (HLD)

**Status:** Live (Rev 3.0 — Simplified to Ansible + SOPS & Minimal `scripts/secret`)  
**Date:** 2027-01-02  
**Target Repository:** `https://github.com/wintermelons/homelab2` (Public)  
**Local Workspace:** `~/homelab` (on `boron`)  
**Related Docs:** `docs/monitoring-hld.md` | `topology.yaml` *(local-only ops logs `~/homelab-todo.md` & `~/homelab-journal.md` stay outside Git)*

---

## 1. Objectives & Design Principles

This document defines the architecture for storing all declarative homelab configuration in the **public** GitHub repository `wintermelons/homelab2` while keeping all credentials, network identifiers, and private operational notes strictly protected.

1. **Public Structure, Private Values:** Anyone browsing `wintermelons/homelab2` sees hostnames (`boron`, `chlorine`, `fluorine`, `caffeine`, `titanium`), hardware specs, ports, pinned Docker Compose layouts, monitoring/alerting rules, Grafana dashboards, architecture HLDs (`docs/`), and scripts — **never** passwords, API keys, webhooks, the root domain FQDN (`network.domain`), Tailscale tailnet names, LAN/Tailscale IPs, MAC addresses, or third-party/location privacy details (`leak_check.denylist`). *(Note: the GitHub repository slug `wintermelons/homelab2` and the repo owner's own name/Linux username `david` are public — scripts/configs still use portable `~/` and `__file__`-relative paths rather than hardcoded `/home/...` paths.)*
2. **Env-Native Static Configs (Zero Config Templates):** Every config file in Git is the **real, static, directly-runnable config** — **no `.tmpl` config files and no config-rendering scripts** (retiring `render-alertmanager.py` and migrating Cloudflare DDNS to `favonia/cloudflare-ddns`). The **only** runtime artifacts derived from `secrets.sops.yaml` are mode-`600` per-stack **`.env` files** (plus `/etc/alloy/alloy.env`, mode `0600` `root:root`, loaded by systemd before dropping to `User=alloy`). Multi-service Compose stacks scope secrets per-service via explicit `${VAR}` `environment:` allowlists (never blanket `env_file: [.env]` across unrelated services), paired with `extra_hosts:`, `secrets: { environment: ... }` (pinned `uid`/`gid`/`mode`), and inline `configs: { content: ... }`.
3. **Full Declarative Config & Secret Recovery (Stateful Backups Pending):** Every declarative config, host setup spec (`topology.yaml` + host notes), and encrypted secret lives inside Git (`secrets.sops.yaml`) using **SOPS + `age`**. Recovering all infrastructure configuration and secrets after losing every host requires only:
   - `git clone https://github.com/wintermelons/homelab2.git`
   - **One** `age` private key (~70 characters, stored in your password manager + verified offline copy)
   - *Honest DR caveat:* Full service continuity after total host loss also requires restoring stateful app data (Section 1.8) from the separate encrypted off-site backup project tracked in `~/homelab-todo.md`. Until off-site state backups are live, this repo provides complete **declarative config & secret recovery**, not stateful data recovery.
4. **Deterministic Rollbacks via Pinned Images:** All container images across the fleet are pinned to exact SemVer, commit, or digest tags (never `:latest` or `:stable`), and declarative configs are versioned alongside encrypted values in Git. Rolling back a broken config change is a clean `git revert` (or `git checkout` for uncommitted changes) followed by `ansible-playbook deploy.yml --limit <host>`. *(See Section 9 for secret-rotation revert caveats.)*
5. **No Plaintext Secrets Inside the Repo Directory:** Generated `.env` and `/etc/alloy/alloy.env` files live strictly in runtime directories **outside** `~/homelab/` (decrypted in memory by Ansible `community.sops.load_vars` and written with `mode: "0600"` and `no_log: true`).
6. **Defense-in-Depth Leak Prevention:** Every commit message, working tree, and push is gated by a simple mechanical **vault-aware leak scanner** (`scripts/check-leaks.py`) that decrypts `secrets.sops.yaml` in memory (fail-closed) — paired with `gitleaks` (for generic token regexes and commit-range history), `.githooks/{commit-msg,pre-commit,pre-push}`, GitHub Secret Scanning / Push Protection, and a `main` branch ruleset.
7. **Single Source of Truth & Docs Boundary:**
   - `topology.yaml` (public, preserving 100% of non-secret operational metadata via hostnames + `secret_ref:` pointers) + `secrets.sops.yaml` (encrypted) **replace** `~/homelab-topology.yaml`, which will be retired once migration is verified.
   - High-level architecture designs (`docs/*-hld.md`) live **in Git** (scrubbed of all private values). Personal operational logs (`~/homelab-journal.md`, `~/homelab-todo.md`) stay **local on `boron`** (outside Git, with off-`boron` backup tracked in `~/homelab-todo.md`); Git commit history serves as the public change log.
8. **Clear Scope Boundary (Config vs. State):** Git tracks **declarative configs**, public architecture docs, and encrypted secrets. Stateful binary data (Nginx Proxy Manager SQLite DB & Let's Encrypt keys, `*arr`/Jellyfin/Frigate databases, Frigate ONNX models & Tailscale certs, Valheim world saves, Prometheus/Loki TSDBs) stays out of Git and is covered by the separate encrypted backup project tracked in `~/homelab-todo.md`.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph External["Off-Site / Public"]
        GH["GitHub (Public): wintermelons/homelab2\nReal Env-Native Configs, Pinned Compose, Rules, Dashboards,\nHLDs (docs/), Public topology.yaml, secrets.sops.yaml (ciphertext)"]
        PM["Password Manager + Verified Offline Backup\n(Single age private key ~70 chars)"]
    end

    subgraph Boron["boron — Control Plane & Orchestrator"]
        AGE["~/.config/sops/age/keys.txt\n(mode 600, OUTSIDE repo)"]
        LOCAL_DOCS["Local Ops Logs (OUTSIDE repo)\nhomelab-journal.md, homelab-todo.md"]

        subgraph Repo["~/homelab (Git Working Tree)"]
            VAULT["secrets.sops.yaml\n(Plaintext keys, AES256-GCM values)"]
            CFGS["Hosts, Common Configs & docs/\n(Env-native configs + Pinned Compose + rules + HLDs)"]
            ANSIBLE["Ansible (community.sops)\nansible.cfg | inventory.yml | deploy.yml | e2e-drill.yml"]
            SCRIPTS["scripts/ & tests/\nsecret (237L) | check-leaks.py (169L) | unittest"]
            HOOKS[".githooks/\ncommit-msg & pre-commit & pre-push"]
        end
    end

    subgraph Fleet["Live Runtime Targets (OUTSIDE repo, explicit per-file sync)"]
        B_LIVE["boron: ~/nginx (LAN-bound, Jellyfin public only),\n~/homepage (tailscale serve), ~/cloudflare-ddns,\n~/monitoring, /etc/docker, /etc/alloy, systemd"]
        C_LIVE["chlorine: ~/arr, ~/jellyfin, ~/monitoring,\n/etc/alloy, systemd"]
        F_LIVE["fluorine: ~/valheim (+ root-owned bepinex/*.cfg),\n~/monitoring, /etc/alloy, systemd"]
        CAF_LIVE["caffeine: ~/nvr, /mnt/nvr_cache/config/config.yaml,\n/etc/modprobe.d/disable-uas.conf"]
        T_LIVE["titanium: /etc/alloy (host-only), systemd textfile collector"]
    end

    PM -.->|"Disaster Recovery"| AGE
    AGE -->|"Decrypt in-memory"| ANSIBLE
    AGE -->|"Zero-stdout agent CLI / leak scan"| SCRIPTS
    VAULT --> ANSIBLE
    VAULT --> SCRIPTS
    CFGS --> ANSIBLE
    ANSIBLE -->|"no_log .env + per-file sync + handlers"| B_LIVE
    ANSIBLE -->|"SSH + sudo + targeted handlers"| C_LIVE
    ANSIBLE -->|"SSH + sudo + Valheim guard"| F_LIVE
    ANSIBLE -->|"SSH (caffeine-system opt-in -K)"| CAF_LIVE
    ANSIBLE -->|"SSH + sudo + Alloy validate"| T_LIVE

    Repo -->|"check-leaks.py + gitleaks"| HOOKS
    HOOKS -->|"git push (main ruleset)"| GH
```

---

## 3. Env-Native Strategy (Zero Generated Configs)

Verified across the fleet's Docker Compose versions (`boron` `2.40.3`, `caffeine` `2.40.1`, `chlorine` `v5.8.1`, `fluorine` `v5.6.0`), every app's native env/file support eliminates generated config files so **only `.env` files** are rendered from `secrets.sops.yaml`:

| App / Config | How `.env` Feeds It (No Generated Configs) | Verified Constraints & Gotchas |
| :--- | :--- | :--- |
| **All `docker-compose.yml` stacks** | All container images pinned to exact SemVer/commit/digest tags. Single-service stacks may use `env_file: [.env]`; **multi-service stacks** (`boron/monitoring`, `chlorine/arr`, `chlorine/monitoring`) inject only needed variables per service via `${VAR}` in `environment:` (never blanket `env_file: [.env]` across unrelated containers, preventing `docker inspect` / `/proc/<pid>/environ` exposure). | `boron` and `chlorine` stacks use `extends: file: ../common.yml`; `deploy.yml` syncs `common/docker/common.yml` → `~/common.yml` first, and `--tags verify` runs `docker compose config --quiet` on all 10 live stacks. |
| **Cloudflare DDNS** *(pre-migrated in Phase 2)* | Migrate from `timothyjmiller/cloudflare-ddns:2.3.1` to pinned **`favonia/cloudflare-ddns`**, 100% env-driven via `.env` (`CLOUDFLARE_API_TOKEN`, `DOMAINS`). Delete legacy `config.json` after cutover. | Must explicitly set **`IP6_PROVIDER=none`** (default enables IPv6), **`TTL=300`** (default is `1`/Auto), and **`PROXIED=false`**. Drop `network_mode: host`. Verify existing Cloudflare token has **`Zone:Zone:Read`** in addition to `Zone:DNS:Edit`. Updates only the DDNS `A` record (leaves `jellyfin`/`valheim` CNAMEs untouched). |
| **Homepage** (`v2.11.0`, `boron`) | Served strictly **LAN/Tailscale-only** (`https://<boron>.<tailnet>` via `tailscale serve` + LAN `:3000`; public NPM proxy disabled). `docker-compose.yml` interpolates `HOMEPAGE_ALLOWED_HOSTS` from `.env` and passes `HOMEPAGE_VAR_*` vars for `services.yaml` / `bookmarks.yaml` (including Valheim's `description:`). | Homepage runs `js-yaml.load()` **before** `{{HOMEPAGE_VAR_*}}` substitution — **always quote** any YAML scalar starting directly with `{{`. Track `docker.yaml` alongside `services`/`bookmarks`/`settings`/`widgets`; never touch runtime `config/logs/`. |
| **Frigate** (`v0.16.3`, `caffeine`) | `docker-compose.yml` passes `FRIGATE_*` vars from `.env` (for `go2rtc.streams`, `ffmpeg.inputs`, `onvif.password`, and `genai.api_key`) **and** maps main-LAN camera hostnames (`reolink`, `amcrest-wifi`) via Compose `extra_hosts:`. | Verified in Frigate `v0.16.3` source (`onvif.py`, `create_config.py`): **`onvif.host` is plain `str` (NOT `EnvString`)**, so `onvif.host` uses `extra_hosts:` hostnames; `go2rtc.streams` uses `{FRIGATE_*}` via Python `str.format()` (keep camera passwords free of `{`/`}` and unquoted `$`). Keep functional camera/zone names intact; strip only credentials, IPs, commented-out credentials (`#- rtsp://...`), and OPSEC-sensitive comments before import. |
| **Alertmanager** (`v0.35.1`, `boron`) | Real static `alertmanager.yml` uses native `webhook_url_file: /run/secrets/discord_alerts_webhook` and `url_file: /run/secrets/healthchecks_watchdog_url`. Compose mounts both from `.env` via `secrets: { environment: ... }` with explicit **`uid: "1000"`, `gid: "1000"`, `mode: 0400`** (matching `user: "1000:1000"`). Links use `--web.external-url=http://${BORON_IP}:9093` (`{{ .ExternalURL }}`) + a 1-line inline `configs: content:` Go template defining `grafana.url`. Retires `render-alertmanager.py`. | **Compose `v2.40.3` quirks:** (1) Standalone Compose injects `secrets:`/`configs:` into the container's overlay2 layer via `CopyToContainer` (not tmpfs), defaulting to `0444` unless `mode: 0400` is set. (2) `ServiceHash` does **not** hash secret values or `configs: content:`, so `deploy.yml`'s monitoring `.env` handler runs **`--force-recreate --no-deps alertmanager prometheus`**. (3) Missing webhook vars fail closed on startup. |
| **Prometheus** (`v3.17.0`, `boron`) | Real static `prometheus.yml` uses hostnames (`boron:9100`, `chlorine:9100`, `fluorine:9100`, `titanium:9100`, `caffeine`, `router`) resolved via a shared `&lan_hosts` `extra_hosts:` YAML anchor attached to **`prometheus`, `blackbox-exporter`, AND `json-exporter`**. The public HTTPS Blackbox probe (`jellyfin` `/health`) uses `file_sd_configs` mounted via Compose `configs: content:` interpolating `${DOMAIN}` from `.env`. | (1) Delegated probes (`blackbox-icmp`, `blackbox-http`, `valheim-status`) are DNS-resolved by `blackbox-exporter` and `json-exporter`, not Prometheus — hence all 3 containers need `extra_hosts:`. (2) Mount `file_sd_configs` **outside** `/etc/prometheus` (e.g., `/etc/prometheus-sd/public-https.yml`) so `./prometheus:/etc/prometheus:ro` does not shadow it. (3) Changing `<ip>:port` to `<host>:port` causes a one-time `instance` label split across ~15 Grafana panels (minimal impact with ~3d TSDB history). (4) `--force-recreate` Prometheus when `.env` changes. |
| **Recyclarr** (`v8.8.1`, `chlorine`) | Real static `recyclarr.yml` uses native `!env_var` for Radarr/Sonarr `api_key` (`base_url` already uses Docker DNS `http://radarr:7878` and `http://sonarr:8989`), fed via service-scoped `environment:` from `.env`. | Standard PyYAML `yaml.safe_load` does not support `!env_var` without a custom constructor, whereas Ansible copies `recyclarr.yml` directly without reparsing it. Do **not** import stale `recyclarr.yml.v7.bak`. |
| **Grafana Alloy** (`v1.23.0`, Fleet) | Two static configs: `common/alloy/config-docker.alloy` (`boron`, `chlorine`, `fluorine`) and `common/alloy/config-host.alloy` (non-Docker `titanium`). Both use `sys.env("LOKI_URL")` and `sys.env("HOSTNAME")` (already exported by `alloy.service` via `Environment=HOSTNAME=%H`), plus a `loki.process` `stage.replace` redaction filter (attached to **both** Docker and `journald` pipelines, using capture-group `(...)` + non-capturing `(?:...)` semantics) stripping RTSP/HTTP-FLV passwords and webhook URLs before Loki. | Packaged `alloy.service` runs as `User=alloy` and only loads `/etc/default/alloy`. Track systemd drop-in `/etc/systemd/system/alloy.service.d/env.conf` adding `EnvironmentFile=/etc/alloy/alloy.env` (owned `root:root`, mode `0600` — systemd reads `EnvironmentFile=` as root before dropping privileges). `alloy-env.conf` and `alloy.env` edits require `daemon-reload` + `systemctl restart alloy` (`SIGHUP` does not re-read `EnvironmentFile`). |
| **Static Configs, Compose & Python Scripts** | Scrub/parameterize all remaining hardcoded private values before Phase 2 commit: `homelab-alerts.yml` (2 IPs), `generate-dashboards.py` & `02-media-jellyfin.json` (Jellyfin domain), `GF_SERVER_ROOT_URL` (`boron`), `JELLYFIN_ADDRESS` (`chlorine`), `HOMEPAGE_ALLOWED_HOSTS` + `services.yaml` (`boron`, using neutral `Downloads (Arr)` group name), 6 legacy `homepage.href` labels (`chlorine`), and replace hardcoded `/home/<user>` in the 3 Python scripts using **`Path(__file__).resolve().parent`** (`generate-dashboards.py`, `install-mods.py`) and explicit env vars or `/home/*/...` discovery (`collect-node-textfiles.py` — **not** `Path.home()`, since `node-textfile-collector.service` and `sudo install-mods.py` run as `root`). | `bepinex/*.cfg` (17 files) verified 100% free of secrets/IPs/domains. `generate-dashboards.py` is authoritative for Grafana dashboards; committed `provisioning/json/*.json` is verified in sync. |

---

## 4. Repository Layout (`~/homelab/`)

```text
~/homelab/
├── .agents/skills/homelab-ops/SKILL.md # Versioned 5-step operational runbook for coding agents
├── .sops.yaml                         # SOPS rules (references public age1... recipient only)
├── .gitignore                         # Blocks .env/.env.*/*.env/.envrc, key/cert/keystore files (*.key/*.pem/*.crt/*.p12/*.pfx/*.jks/*[Kk][Ee][Yy]*.txt/keys.json/*.age/*.decrypted*), DBs (+ WAL/SHM/journal), logs, backups (*.bak*), & temp files
├── .githooks/                         # Tracked Git hooks (enabled via git config core.hooksPath .githooks)
│   ├── commit-msg                     # Runs check-leaks.py --repo "$ROOT" --file "$1"
│   ├── pre-commit                     # Runs check-leaks.py --repo "$ROOT" && gitleaks git --pre-commit --staged --redact --no-banner
│   └── pre-push                       # Runs check-leaks.py --repo "$ROOT" && gitleaks git --log-opts="<remote>..<local>" --redact --no-banner --platform github (or --log-opts="<local>" for new branches)
├── AGENTS.md                          # Repository-level GitOps invariants for coding agents
├── README.md                          # Public architecture & hardware overview
├── LICENSE
├── docs/
│   ├── gitops-hld.md                  # GitOps & encrypted secrets HLD (this document)
│   └── monitoring-hld.md              # Monitoring, logging & alerting HLD
├── topology.yaml                      # Public fleet inventory (100% non-secret ops metadata + secret_ref pointers)
├── secrets.sops.yaml                  # Encrypted KV vault (plaintext keys, AES256-GCM encrypted values)
├── ansible.cfg                        # Ansible defaults & SSH pipelining config
├── inventory.yml                      # Ansible fleet inventory (uses ~/.ssh/config host aliases; zero IPs)
├── deploy.yml                         # Ansible fleet deployment playbook (community.sops + targeted handlers + --tags verify)
├── e2e-drill.yml                      # Opt-in downtime drill: backup & regenerate all env files + cold-relaunch & verify
├── common/
│   ├── docker/
│   │   └── common.yml                 # Shared Docker Compose defaults (synced to ~/common.yml on boron & chlorine)
│   ├── alloy/
│   │   ├── config-docker.alloy        # Docker-host Alloy config (sys.env HOSTNAME + LOKI_URL + secret scrubber)
│   │   └── config-host.alloy          # Non-Docker Alloy config for titanium (journal/kernel only)
│   └── systemd/
│       ├── alloy-env.conf             # /etc/systemd/system/alloy.service.d/env.conf -> EnvironmentFile=/etc/alloy/alloy.env
│       ├── prometheus-node-exporter.default # /etc/default/prometheus-node-exporter (textfile & systemd collectors)
│       ├── node-textfile-collector.service
│       ├── node-textfile-collector.timer
│       └── collect-node-textfiles.py  # Shared SMART / reboot / backup / subscription collector (no hardcoded user paths)
├── hosts/
│   ├── boron/
│   │   ├── cloudflare-ddns/
│   │   │   └── docker-compose.yml     # Migrated to pinned favonia/cloudflare-ddns (IP6_PROVIDER=none, TTL=300, PROXIED=false)
│   │   ├── homepage/
│   │   │   ├── docker-compose.yml     # Pinned v2.11.0; LAN/tailnet-only; env_file for HOMEPAGE_VAR_*
│   │   │   └── config/
│   │   │       ├── services.yaml      # Real config using {{HOMEPAGE_VAR_*}} (quoted where starting with {{)
│   │   │       ├── bookmarks.yaml
│   │   │       ├── settings.yaml
│   │   │       ├── widgets.yaml
│   │   │       └── docker.yaml        # Documents why dockerproxy is intentionally disabled
│   │   ├── nginx/
│   │   │   └── docker-compose.yml     # Pinned 2.17.1; bound to ${BORON_IP}:80/443/81 (data/ & letsencrypt/ out of Git)
│   │   ├── monitoring/
│   │   │   ├── docker-compose.yml     # All images pinned; per-service env allowlists, &lan_hosts extra_hosts, secrets, configs
│   │   │   ├── subscriptions.json     # Expiry dates only (no credentials or personal names)
│   │   │   ├── alertmanager/
│   │   │   │   └── alertmanager.yml   # Real static config using webhook_url_file & url_file (no render script)
│   │   │   ├── blackbox/blackbox.yml
│   │   │   ├── json-exporter/config.yml
│   │   │   ├── loki/
│   │   │   │   ├── loki-config.yaml
│   │   │   │   └── rules/fake/kernel-alerts.yaml
│   │   │   ├── prometheus/
│   │   │   │   ├── prometheus.yml     # Real static config using hostnames + /etc/prometheus-sd/public-https.yml
│   │   │   │   └── rules/homelab-alerts.yml
│   │   │   └── grafana/
│   │   │       ├── generate-dashboards.py  # Authoritative dashboard generator (__file__-relative)
│   │   │       └── provisioning/      # datasources.yml, dashboards.yml, json/*.json (verified in sync)
│   │   └── system/
│   │       ├── docker-daemon.json     # /etc/docker/daemon.json
│   │       ├── 99-tailscale.conf      # /etc/sysctl.d/99-tailscale.conf
│   │       ├── tailscale-serve.md     # Documents tailscale serve --bg http://127.0.0.1:3000 (tailnet-only Homepage)
│   │       └── hardening-notes.md     # Documents masked sleep targets & smartmontools
│   ├── chlorine/
│   │   ├── arr/
│   │   │   ├── docker-compose.yml     # Pinned LSCR/Recyclarr images; service-scoped env; legacy homepage.href removed
│   │   │   └── recyclarr/
│   │   │       ├── recyclarr.yml      # Real config using !env_var
│   │   │       └── settings.yml
│   │   ├── jellyfin/
│   │   │   ├── docker-compose.yml     # Pinned jellyfin:12.4
│   │   │   └── config-notes.md        # Documents KnownProxies & EnableMetrics
│   │   ├── monitoring/
│   │   │   └── docker-compose.yml     # Pinned exporters; service-scoped env + ${CHLORINE_IP}; depends on arr_default
│   │   └── system/
│   │       └── fstab-notes.md         # Documents /hdd mount layout
│   ├── fluorine/
│   │   ├── valheim/
│   │   │   ├── docker-compose.yml     # Pinned sha-0ab6cdcc16dd (mode 0644 once SERVER_PASS moves to .env)
│   │   │   ├── install-mods.py        # __file__-relative mod installer (safe under sudo)
│   │   │   └── bepinex/               # 17 tracked *.cfg files (synced explicitly with sudo; never --delete plugins/)
│   │   └── monitoring/
│   │       └── docker-compose.yml     # Pinned cAdvisor v0.52.1
│   ├── caffeine/
│   │   ├── nvr/
│   │   │   ├── docker-compose.yml     # Pinned frigate:0.16.3; FRIGATE_* env + extra_hosts for onvif.host
│   │   │   ├── config.yaml            # Real Frigate config (comments/OPSEC scrubbed; {FRIGATE_*} + onvif extra_hosts)
│   │   │   └── README.md              # Documents ONNX models, Tailscale Serve TLS, & deferred monitoring onboarding
│   │   └── system/
│   │       ├── disable-uas.conf       # /etc/modprobe.d/disable-uas.conf
│   │       ├── grub-cmdline.md        # Documents Alder Lake C-state & NVMe APST flags
│   │       └── netplan-fstab-notes.md # Documents dual-NIC (eth_router / eth_poe) & XFS mounts (/mnt/nvr_*)
│   └── titanium/
│       └── README.md                  # Non-Docker host; inherits common systemd + config-host.alloy
├── scripts/
│   ├── secret                         # Minimal zero-stdout SOPS wrapper (keys, get-ns, exec, set)
│   └── check-leaks.py                 # Simple mechanical vault-aware leak scanner + fail-closed SOPS MAC audit
└── tests/
    ├── test_check_leaks.py            # Unit tests: fail-closed SOPS audit, mechanical vault/MAC/%-encoding/denylist/self-scan, real .githooks
    └── test_secret.py                 # Unit tests: keys, get-ns allowlist, exec env injection, stdin set (run via python3 -m unittest)
```

---

## 5. Secret Vault (`SOPS` + `age`) & Public `topology.yaml`

### Key Management & Verification
- **Algorithm:** `age` (X25519 + ChaCha20-Poly1305) wrapping SOPS per-value `AES256_GCM` data keys.
- **Public key (`age1...`):** Committed in `.sops.yaml` (safe to publish).
- **Private key (`AGE-SECRET-KEY-1...`):** Stored strictly outside the repo in:
  1. `boron`: `~/.config/sops/age/keys.txt` (mode `600`). Ansible (`deploy.yml`) and `scripts/secret` run unprivileged (never under `sudo`), elevating only individual root-owned file installs via `become: true`.
  2. Off-site recovery: saved in your password manager (plus an optional offline printed/QR copy in physical storage).
- **Mandatory Phase 1 Backup Verification Gate:** Generate `~/.config/sops/age/keys.txt` (`chmod 600`) on `boron` **without ever printing or reading the private key into agent chat/stdout**; link the local file path directly to the operator so they can copy it into their password manager out-of-band. Before proceeding past Phase 1, the operator confirms backup (and when SSH/terminal access is available, verifies both public-key identity and round-trip decryption via silent prompt without touching disk or bash history):
  ```bash
  # Compare derived public key against .sops.yaml and test decrypt without touching disk or bash history
  read -rs SOPS_AGE_KEY && printf '%s\n' "$SOPS_AGE_KEY" | age-keygen -y && SOPS_AGE_KEY="$SOPS_AGE_KEY" sops -d secrets.sops.yaml >/dev/null; unset SOPS_AGE_KEY
  ```

### Vault Schema (`secrets.sops.yaml`)
All values are encrypted; key names stay plaintext and **neutral** (no physical room names or identifying strings). Only genuine secrets live in `secrets.sops.yaml` (generic default usernames like `admin` live in public config/manifest, with camera default usernames tracked in `~/homelab-todo.md` to rotate to unique vaulted usernames later), so `scripts/check-leaks.py` scans **every** vaulted value uniformly with no key-skip allowlist:

| Namespace | Encrypted Keys |
| :--- | :--- |
| **`network`** | `domain` *(FQDN with TLD)*, `tailnet_domain`, `lan_subnet`, `gateway_ip` |
| **`hosts.<name>`** | `lan_ip`, `mac`, `tailscale_ip` (where applicable), `poe_subnet` / `poe_ip` (`caffeine`) |
| **`router`** | `admin_password` *(unique 20-char password, decoupled from NZBGet)* |
| **`cloudflare`** | `api_token` *(verified `Zone:Zone:Read` + `Zone:DNS:Edit`)*, `zone_id` |
| **`monitoring`** | `grafana_admin_password`, `discord_alerts_webhook`, `healthchecks_watchdog_url` *(generic `admin` username kept in public manifest; retired `#events` webhook revoked at Discord & omitted)* |
| **`media`** | `jellyfin_exporter_api_key`, `radarr_api_key`, `sonarr_api_key`, `bazarr_api_key`, `prowlarr_api_key`, `nzbget_control_user` *(rotated off public GitHub handle)*, `nzbget_control_pass` *(unique 24-char)*, `nzbget_restricted_user`, `nzbget_restricted_pass`, `usenet_credentials_sheet_id` |
| **`valheim`** | `server_name`, `world_name`, `server_pass` |
| **`frigate`** | `genai_api_key`, neutral-named camera IPs (PoE subnet + main-LAN cameras), camera stream/ONVIF passwords *(generic camera default usernames live in public manifest until rotated off defaults per `~/homelab-todo.md`; unused `FRIGATE_RTSP_PASSWORD` boilerplate omitted)* |
| **`leak_check`** | `denylist` *(encrypted list of private strings — third-party names, physical city/location, etc. — loaded in memory by `scripts/check-leaks.py` so zero sensitive terms appear in public scanner code)* |

### Public `topology.yaml` Schema (Preserving 100% of Operational Metadata)
Before retiring `~/homelab-topology.yaml`, public `topology.yaml` must capture all non-secret operational knowledge using hostnames and `secret_ref:` pointers (zero raw IPs, domains, MACs, or third-party/location privacy details):
- **`router`**: model, firmware, encrypted LuCI API protocol notes & endpoints, `reboot_schedule` (`enabled: false`), and port-forwarding table (referencing target hostnames, protocols, ports, enabled flags).
- **`public_ingress`**: Cloudflare DDNS record structure (subdomain labels, types, TTL, proxied flags), Nginx Proxy Manager proxy hosts table (IDs, subdomain labels, `enabled` state, upstream hostname:port, cert IDs, HSTS/websockets, `default-site: 444`), and Tailscale Serve tailnet-only routes (`boron` Homepage, `caffeine` Frigate).
- **`ssh`**: `user: david` *(owner Linux username; portable `~/` paths still used everywhere in configs/scripts)*, key inventory (`id_ed25519`, `id_ed25519_github_homelab2`, `id_ed25519_github_signing`), `~/.ssh/config` host aliases, and per-host passwordless-vs-interactive `sudo` matrix.
- **`monitoring`**: retention budgets, Grafana `anonymous_lan_viewer: true`, alerting channel summary, and WAN exposure (`none`).
- **`hosts.<name>`**: hardware, OS, timezone, role, hardening state, native agents, Tailscale posture, pinned container inventory, Usenet provider specs, Prowlarr indexers/syncs, & `usenet_credentials_sheet` pointer (`gdrive_file_id_ref`, scrubbed of personal names), Valheim world modifiers / mod packages / backup schedule, and `caffeine` kernel/modprobe/storage tweaks.

### Zero-Stdout Agent-Friendly CLI (`scripts/secret`)
To prevent plaintext secrets from entering LLM context, Antigravity transcripts (`transcript*.jsonl`), or `/proc/<pid>/cmdline`:
- `./scripts/secret keys` — lists all key paths without decrypting values.
- `./scripts/secret get-ns <namespace>` — returns a non-credential namespace as JSON in one call, **enforcing a hardcoded allowlist (`network`, `hosts.*`)** so credential namespaces (`media`, `frigate`, `monitoring`, `router`, `cloudflare`) can never be dumped to stdout/transcripts (agents also use `~/.ssh/config` host aliases first so LAN IPs are rarely needed).
- `./scripts/secret exec -e VAR=dot.path [...] -- <cmd ...>` — decrypts requested keys in memory and injects them directly into `<cmd>`'s child environment so raw credentials never touch stdout or transcripts.
- `./scripts/secret set <dot.path>` — reads the new value from stdin (never argv), mutates decrypted YAML **in memory**, and re-encrypts via `sops --encrypt /dev/stdin` (never shelling out to `sops --set`, which leaks values in process argv).
- For manual human editing or ad-hoc inspection, run `sops secrets.sops.yaml` directly.

---

## 6. Deployment & Verification (`deploy.yml`, `inventory.yml`, `e2e-drill.yml`)

Fleet deployment uses standard **Ansible** (`ansible.cfg`, `inventory.yml`, `deploy.yml`) with the `community.sops` collection (replacing the initial custom `scripts/deploy.py` and `deploy-manifest.yaml`):

```bash
ansible-playbook deploy.yml --check --diff                  # Fleet-wide read-only drift check
ansible-playbook deploy.yml --limit boron --tags monitoring # Apply a single host/service
ansible-playbook deploy.yml --tags verify                   # Zero-downtime config + live health check (<10s)
ansible-playbook deploy.yml --limit fluorine -e force=true  # Override Valheim active-player guard
ansible-playbook deploy.yml --limit caffeine --tags caffeine-system -K  # Interactive sudo target
ansible-playbook e2e-drill.yml -e confirm_downtime=true     # Opt-in full env backup/regen + cold-relaunch drill
```

### Key Properties
- **In-Memory SOPS Decryption & Zero-Leak Diffs:** `community.sops.load_vars` decrypts `secrets.sops.yaml` in memory (`no_log: true`), aliased cleanly to `secrets` in `inventory.yml` (`inject_facts_as_vars = False` for Ansible 2.24+ compatibility). Every `.env` / `/etc/alloy/alloy.env` `copy` task sets `mode: "0600"` and `no_log: true` so `--check --diff` reports drift accurately without printing credentials.
- **No Blanket `--delete` on Stateful Directories:** Explicit file copies (and targeted `with_fileglob` for `homepage/config/*.yaml` and `bepinex/*.cfg`) protect co-located stateful data (`frigate.db`, ONNX models, `recyclarr/{state,repositories}`, `bepinex/plugins/`, NPM `data/`/`letsencrypt/`). `ansible.posix.synchronize` with `delete: true` (`checksum: true`, `times: false`) is used only on pure config leaf directories (`prometheus/rules/`, `loki/rules/fake/`, `grafana/provisioning/dashboards/json/`).
- **Targeted Handlers & Live Validation:** Handlers only run when files actually change:
  - `env HOSTNAME=... LOKI_URL=... alloy validate %s` runs on `/etc/alloy/config.alloy` before installation (prefixed with `env` because Ansible executes `validate:` without a shell).
  - `docker exec prometheus promtool check config` and `docker exec alertmanager amtool check-config` run immediately before `/-/reload`.
  - `boron`'s monitoring `.env` change triggers `--force-recreate --no-deps alertmanager prometheus` for Compose `secrets: environment:` / `configs: content:`.
  - `fluorine`'s Valheim handler queries `:8080/status.json` (parsed via `from_json` since the endpoint omits `Content-Type: application/json`) and aborts if `player_count > 0` unless `-e force=true` is passed.
- **Non-Interactive Fleet Safety:** `inventory.yml` relies on `~/.ssh/config` host aliases (zero IPs in Git) and `BatchMode=yes`. `caffeine`'s interactive-sudo system file (`/etc/modprobe.d/disable-uas.conf`) is tagged `[never, caffeine-system]` so unattended fleet runs never hang waiting for a password.
- **Two-Tier Verification:**
  1. **Zero-downtime routine verification (`ansible-playbook deploy.yml --tags verify`):** Validates all 4 live Alloy configs, all 10 Docker Compose stacks (`docker compose config --quiet`), `promtool`, `amtool`, `24/24` Prometheus targets `UP`, Alertmanager (`Watchdog` only), and HTTP `200` on Homepage, Jellyfin, Frigate, and Valheim (`player_count` schema) in `<10s`.
  2. **Non-destructive full-cycle E2E drill (`ansible-playbook e2e-drill.yml -e confirm_downtime=true`):** Guarded by `-e confirm_downtime=true` and the Valheim active-player check. Snapshots SHA-256 + `0600` mode of all 12 live `.env` / `alloy.env` files, moves them aside to sibling `.e2e-backup` files (failing closed if any leftover backup exists), runs the unmodified `deploy.yml`, asserts 12/12 byte-for-byte SHA-256 + `0600` matches (keeping `.e2e-backup` intact for diffing/rollback on any failure, cleaning up only on match), force-recreates all 17 `.env`-backed containers + 4 Alloy daemons, and waits for full live fleet convergence (`~2m`).

---

## 7. Multi-Layer Secret Leak Prevention

| Layer | Mechanism | What It Catches |
| :--- | :--- | :--- |
| **1. Structural** | Live `.env` / `alloy.env` files live outside `~/homelab/`; strict `.gitignore` blocking `.env`, `.env.*`, `*.env`, `.envrc`, `*.key`, `*.pem`, `*.crt`, `*.p12`, `*.pfx`, `*.jks`, `*[Kk][Ee][Yy]*.txt`, `keys.json`, `*.age`, `*.decrypted`, `*.decrypted.*`, `*.db`/`*.sqlite`/`*.sqlite3` (+ `-wal`/`-shm`/`-journal` sidecars), `*.log`, `*.log.*`, `logs/`, `*.bak`, `*.bak-*`, `*.bak.*`, `*.swp`, `*.swo`, `*.tmp` *(never ignoring `config.json` or `*.json`)* | Prevents live secret files (`.env`, `alloy.env`, NPM `keys.json`), SQLite DBs & WAL/SHM/journal sidecars, runtime logs (`homepage.log`), TLS certs/keystores, editor temp files, and dated/numbered backups (`recyclarr.yml.v7.bak`, `system.xml.bak-20261228`) from ever entering the Git working tree |
| **2. Mechanical Vault-Aware Scanner** | `scripts/check-leaks.py` (~170 lines) decrypts `secrets.sops.yaml` in memory (fail-closed) and mechanically scans **100%** of tracked & non-ignored repo files (**including `scripts/check-leaks.py` and `LICENSE`**, zero file skips — auditing `secrets.sops.yaml`'s ciphertext & scanning its plaintext keys/metadata) — plus `--file <path>` for `commit-msg` — checking both filenames and line content via case-insensitive substring matching (plus MAC `:` ↔ `-` swap and `urllib.parse.unquote` when `%` is present) for **every** vaulted secret, IP, domain, MAC, and `leak_check.denylist` item (zero key exceptions). Zero secret echo (prints only path, line, and vault key path). Generic token/regex detection is delegated to `gitleaks` (Layer 4). | Catches custom passwords, IPs, domains, MACs, and denylisted third-party/location strings across 100% of the repo (including the scanner itself) with minimal, human-auditable code |
| **3. Fail-Closed Vault Integrity Audit** | `scripts/check-leaks.py` parses `secrets.sops.yaml`, recursively checks every mapping, **list item**, and **YAML comment** for plaintext leakage, and runs `sops -d` to verify full cryptographic MAC integrity (failing closed if decryption fails) | Blocks committing partially encrypted, commented, corrupted, or plaintext `secrets.sops.yaml` |
| **4. Generic Secret Scanner** | Pinned `gitleaks v8.30.1` (`gitleaks git --pre-commit --staged --redact --no-banner` on `pre-commit`; `gitleaks git --log-opts="<remote>..<local>" --redact --no-banner --platform github` on `pre-push`, or `--log-opts="<local>"` for new branches; `gitleaks git --redact --no-banner` + `gitleaks dir --redact --no-banner` for full-repo/working-tree scans). *(Phase 1 gotcha: `gitleaks v8.30.1` flags `key: age1...` as `generic-api-key` — avoid `key: age1...` comments in `.sops.yaml`/docs or add a narrow `.gitleaks.toml` allowlist for `age1[a-z0-9]{58}`.)* | Independent second engine catching brand-new tokens/keys not yet in the vault |
| **5. Automated Git Hooks** | `.githooks/commit-msg`, `.githooks/pre-commit`, and `.githooks/pre-push` (tracked in repo, enabled via `git config core.hooksPath .githooks`) | Enforces Layers 2–4 automatically on every local commit message, commit, and push |
| **6. GitHub Server-Side Guardrails** | GitHub Secret Scanning + Push Protection **plus a `main` branch ruleset** blocking force-push and branch deletion by `boron`'s deploy key | Server-side safety net for known provider token formats (Cloudflare, Discord, Google) and history immutability *(note: ~75% of vault items are custom passwords/IPs/32-hex keys not covered by GitHub Push Protection, making Layers 1–5 primary)* |

---

## 8. `homelab-ops` Skill & Agent Rules Workflow

Repository invariants live in `AGENTS.md`, and the full operational runbook lives in `.agents/skills/homelab-ops/SKILL.md` (with `boron`-local ops-log instructions in `~/AGENTS.md` outside Git), enforcing this 5-step loop:

1. **Read Before Acting:** Read `~/homelab/topology.yaml`, `~/homelab-todo.md`, and the bottom of `~/homelab-journal.md`.
2. **Zero-Stdout Secret Access:** Use `~/.ssh/config` host aliases for SSH, `./scripts/secret get-ns` for non-credential network lookups, and `./scripts/secret exec -e ... -- <cmd>` whenever running authenticated API calls — **never** print raw credentials to stdout (humans edit directly via `sops secrets.sops.yaml`) or write them into repo files, commit messages, journal, or to-do.
3. **Edit in Repo First (Declarative) vs. Out-of-Band (UI/Router):**
   - *Declarative configs:* Edit inside `~/homelab/` first (never edit only the live deployed copy and let Git drift).
   - *Out-of-band state (router LuCI rules, NPM UI proxy hosts, `*arr` UI settings):* Apply live → update `topology.yaml` / `secrets.sops.yaml` immediately → commit & push.
4. **Test, Diff, Deploy & Verify:** Whenever modifying `scripts/`, run `python3 -m unittest discover -s tests` first. Then run `ansible-playbook deploy.yml --limit <host> --check --diff`, apply with `ansible-playbook deploy.yml --limit <host>`, and verify via `ansible-playbook deploy.yml --tags verify` (`24/24` Prometheus targets UP, only `Watchdog` active, Homepage/Jellyfin/Frigate/Valheim healthy). If an uncommitted change fails live verification, roll back cleanly via `git checkout -- <path> && ansible-playbook deploy.yml --limit <host>`.
5. **Leak-Check, Commit & Push:**
   - Commit in `~/homelab/` (`.githooks/pre-commit` & `commit-msg` run automatically; commits are SSH-signed via `boron`'s dedicated automation signing key).
   - Append the Git trailer `Assisted-by: Antigravity` at the bottom of agent-driven commit messages (preceded by a blank line).
   - Run `git push origin main` (`.githooks/pre-push` scans full `<remote>..<local>` history; authenticates via `boron`'s repo-scoped SSH deploy key scoped under `Host github-homelab2` in `~/.ssh/config`, with `origin` set to `git@github-homelab2:wintermelons/homelab2.git`).
   - Update `boron`-local `~/homelab-journal.md` and `~/homelab-todo.md`.

---

## 9. Disaster Recovery, Rollback & Incident Runbooks

### 9.1 Rollback a Bad Config Change
- **Before committing:** `git checkout -- hosts/<host>/... && ansible-playbook deploy.yml --limit <host>`
- **After committing:**
  ```bash
  cd ~/homelab
  git log --oneline -n 10
  git revert <bad-commit-sha>          # Reverts config + pinned image tags atomically
  ansible-playbook deploy.yml --limit <host>
  git push origin main
  ```
- **Secret-Rotation Revert Warning:** **Never** blindly `git revert` a commit that rotated an external credential (Cloudflare token, Discord webhook, Healthchecks URL, router/app API key) — doing so puts a revoked credential back into `secrets.sops.yaml`. Revert only the config file hunks (`git checkout <good-sha> -- hosts/...`) or rotate forward. Also note Grafana applies `GF_SECURITY_ADMIN_PASSWORD` only on initial DB creation; password changes on an existing DB require `grafana cli admin reset-admin-password`.

### 9.2 Compromised `age` Key or Public Secret Leak Incident Runbook
Because `wintermelons/homelab2` is **public**, `secrets.sops.yaml` is publicly scrapeable across **all Git history** and plaintext commits are harvested by automated bots within seconds. Neither `git revert`, force-push, nor `sops updatekeys` alone revokes exposure:
1. **Treat every exposed credential as immediately burned** — if `~/.config/sops/age/keys.txt` is compromised, that means **every secret ever committed in any revision of `secrets.sops.yaml`**.
2. **Revoke & rotate upstream immediately** (prioritized by blast radius): `cloudflare.api_token`, `boron` GitHub deploy key & SSH signing key, `router.admin_password`, `frigate.genai_api_key`, `discord_alerts_webhook` & `healthchecks_watchdog_url`, `grafana_admin_password`, `*arr`/Jellyfin/NZBGet/Frigate credentials, `valheim.server_pass`, and fleet SSH keys (`~/.ssh/id_ed25519`).
3. **Rotate the `age` keypair:** Generate a new `age` key, update `.sops.yaml`, temporarily keep **both** old and new private keys in `~/.config/sops/age/keys.txt` while running `sops updatekeys secrets.sops.yaml`, immediately remove the old key, back up and round-trip verify the new key in your password manager, and update every rotated credential in `secrets.sops.yaml`.
4. **Deploy & audit:** Run `ansible-playbook deploy.yml`, push updated vault, and audit GitHub/Cloudflare/NPM/router logs.

### 9.3 Rebuild `boron` Alone (Single-Host Failure While Fleet Stays Live)
1. Provision fresh Ubuntu host on `boron` (primary admin user `david`, UID `1000`, `NOPASSWD` sudo, `America/Los_Angeles`). If replacing hardware (new NIC MAC), update the router's `boron` DHCP reservation to the new MAC first (required so `${BORON_IP}:80/443/81` binds cleanly in NPM) and update `hosts.boron.mac` in the vault. Restore `age` key to `~/.config/sops/age/keys.txt` (`chmod 600`) and clone `https://github.com/wintermelons/homelab2.git ~/homelab`.
2. Set up `boron`'s OS environment directly from `topology.yaml` and `hosts/boron/system/` (human or agent): install Docker/Compose, `ansible` (`13.1.0+dfsg-1ubuntu1` via Ubuntu APT, bundling `community.sops`), `age` (`1.2.1-1build1` via APT), pinned **`sops v3.13.3`** binary from GitHub Releases (binary SHA-256 `e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b`; verify via `sops-v3.13.3.checksums.sigstore.json` / Rekor; pass `--disable-version-check` or `SOPS_DISABLE_VERSION_CHECK=true` on `sops --version` in scripts/tests), pinned **`gitleaks v8.30.1`** binary from GitHub Releases (tarball SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, binary SHA-256 `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509` — **do NOT install Ubuntu APT's stale `gitleaks 8.16.0-1build2`**, which lacks `gitleaks git` / `--platform`), `prometheus-node-exporter`, `smartmontools`, `alloy` (+ `adm`/`systemd-journal`/`docker` groups), `tailscale`, `python3-yaml`, and `rsync`; mask sleep targets; apply `/etc/sysctl.d/99-tailscale.conf` (`ip_forward=1`); run `git config core.hooksPath .githooks`; and ensure `monitoring_alertmanager_data` is owned `1000:1000` (or use host bind mount `./alertmanager/data`).
3. Delete the dead `boron` node in the Tailscale Admin Console (preventing a `boron-1` hostname collision against `HOMEPAGE_ALLOWED_HOSTS`), then join Tailscale (`tailscale up --advertise-routes=<lan_subnet>`, disable key expiry, approve route, and enable `tailscale serve --bg http://127.0.0.1:3000`).
4. Generate new `boron` SSH keypair and distribute to live `chlorine`/`fluorine`/`caffeine`/`titanium` (`~/.ssh/authorized_keys` + `~/.ssh/config`). Revoke old `boron` GitHub Deploy Key & Signing Key, register fresh keys, and switch remote to SSH.
5. Restore `boron` stateful backups (NPM `data/` + `letsencrypt/`, Grafana/Prometheus/Loki data, and local ops docs once off-host backups exist), then run `ansible-playbook deploy.yml --limit boron` (do **not** touch healthy remote hosts until `ansible-playbook deploy.yml --check --diff` is reviewed).

### 9.4 Full Rebuild After Losing All Servers
1. Provision fresh Ubuntu hosts (primary admin user `david`, UID `1000`, `NOPASSWD` sudo, `America/Los_Angeles`, SSH keys + `~/.ssh/config`, and router DHCP reservations / port forwards per `topology.yaml`).
2. Restore the single `age` private key from your password manager to `boron:~/.config/sops/age/keys.txt` (`chmod 600`), clone `wintermelons/homelab2` to `~/homelab` (`git config core.hooksPath .githooks`), and have an agent (or operator) provision each host's OS packages, APT repos, `ansible` on `boron` (`13.1.0+dfsg-1ubuntu1` via APT), `age` (`1.2.1` via APT), pinned **`sops v3.13.3`** (SHA-256 `e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b`, Sigstore-verified), pinned **`gitleaks v8.30.1`** (tarball SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, binary SHA-256 `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509` — **not** Ubuntu APT's stale `8.16.0`), Alloy groups, `boron` sleep masking + `ip_forward=1`, and `monitoring_alertmanager_data` UID `1000` ownership referencing `topology.yaml` and `hosts/<host>/system/`.
3. Apply host-specific storage/kernel configs documented in Git: `caffeine` Netplan dual-NIC (`eth_router`/`eth_poe`), `/etc/fstab` XFS mounts (`/mnt/nvr_cache`, `/mnt/nvr_storage`), GRUB cmdline + `update-grub` + `update-initramfs -u` + reboot; `chlorine` `/hdd` fstab mount.
4. Restore stateful app data from off-site encrypted backups (NPM SQLite/certs, `*arr`/Jellyfin/Frigate DBs & ONNX models, Valheim worlds). *(If rebuilding bare without state backups, note fresh `*arr`/Jellyfin instances auto-generate new API keys that must be synced back into `secrets.sops.yaml`, and Jellyfin `config-notes.md` settings must be re-applied.)*
5. Run `ansible-playbook deploy.yml` for the fleet (`chlorine` deploys `arr` before `monitoring`; on `fluorine`, also run `sudo python3 ~/valheim/install-mods.py` to fetch BepInEx mod DLLs), then enable `boron` & `caffeine` `tailscale serve`. *(If an older pinned digest/commit tag such as `nzbget-exporter@sha256:...` or `valheim-server:sha-...` is ever pruned upstream during a distant DR rebuild, bump to the latest verified tag and re-validate.)*

---

## 10. Key Decisions & Rejected Alternatives

| Area | Decision | Rejected Alternatives & Why |
| :--- | :--- | :--- |
| **Repo Visibility** | **Public** (`wintermelons/homelab2`) with all secrets, domains, tailnet names, LAN/Tailscale IPs, MACs, and third-party/location strings encrypted in the vault. | **Private repo** — rejected because the user wants a public IaC repo while keeping network identity and credentials private. |
| **Secret Storage** | **SOPS + `age`** (`secrets.sops.yaml` committed in Git; single `age` private key stored outside repo + verified password manager backup). | **`git-crypt` / `transcrypt`** (fail-open filter risk, opaque diffs); **Ansible Vault** (whole-file diffs, Ansible lock-in); **HashiCorp Vault / OpenBao / Vaultwarden** (chicken-and-egg DR trap, extra daemon); **SaaS Secret Managers** (paid/SaaS dependency, not versioned atomically with Git). |
| **Config Parameterization** | **Env-native static configs** + mode-`600` `.env` files only, service-scoped `environment:` on multi-service stacks, pinned SemVer/commit/digest images, and `tailscale serve` for private web UIs. | **Config templating (`*.tmpl` + render scripts)** — rejected to avoid template indirection and duplicate maintenance; **`:latest` image tags** — rejected because they break deterministic `git revert` and DR rebuilds. |
| **Deployment Engine** | **Standard Ansible + `community.sops`** (`ansible.cfg`, `inventory.yml`, `deploy.yml` with `--tags verify`, plus opt-in `e2e-drill.yml`). | **Custom Python deploy engine (`scripts/deploy.py` + `deploy-manifest.yaml`, ~4,911 lines incl. tests)** — built in Phase 1 and retired in Phase 4 because it reinvented SSH/local transport, diffs, `no_log`, sudo elevation, and handlers with bespoke complexity. |
| **Secret Access CLI** | **Minimal ~237-line `scripts/secret`** (`keys`, `get-ns`, `exec`, stdin `set`) for zero-stdout agent workflows; raw `sops` for humans. | **725-line defensive wrapper** (retired redundant `exists`/`get`/`edit`, dual CLI parser, flock, and round-trip ceremony); **raw `sops` alone for agents** (`sops exec-env` requires flat files, `sops --set` leaks values in argv, `sops -d` dumps all secrets into LLM context). |
| **Topology & Ops Docs** | **Retire `~/homelab-topology.yaml`** once replaced by comprehensive public `topology.yaml` + `secrets.sops.yaml`; store scrubbed HLDs in `docs/`; keep `~/homelab-journal.md` and `~/homelab-todo.md` **local on `boron`** (with off-host backup tracked in to-do). | **Keeping duplicate topology files** (inevitable drift); **Checking personal journal/to-do into public Git** (unnecessary scrubbing burden; Git commit history serves as public change log). |

---

## 11. Phased Implementation Plan

**Execution Governance:**
- **Phase-by-phase human approval:** Execute strictly one phase at a time; pause after each phase for human review and explicit approval before beginning the next phase.
- **Adversarial review & verification per phase:** Each phase requires consensus across at least 5 adversarial reviewers plus independent verifiers confirming conformance to both the letter and intent of this HLD before presenting results for human approval.
- **First-push gate:** Never execute `git push` of the newly populated repository (Phase 3) until the operator has manually reviewed the staged/committed contents and explicitly approved pushing.

*Completed Prerequisites (2026-12-31):*
- *Created locked-down public `wintermelons/homelab2` repo (Issues/PRs/Wiki/Projects/Discussions disabled, Secret Scanning + Push Protection enabled), configured `boron`'s repo-scoped SSH deploy key & verified SSH commit signing, and initialized `~/homelab`.*
- *Locked down public exposure: disabled `homelab.<domain>` in NPM (`default-site=444`), bound NPM to `boron`'s LAN IP, moved Homepage to tailnet-only `tailscale serve` (leaving only Jellyfin & Valheim public).*
- *Completed pre-migration credential hygiene: revoked retired Discord `#events` webhook, rotated NZBGet control username (off the public GitHub handle) and password, and rotated TP-Link AX55 router admin password.*
- *Pinned all 19 fleet container images to exact SemVer, commit, or digest tags.*

### Phase 0 — Local Tooling & Repo Hardening
- Install `age` (`1.2.1-1build1` via Ubuntu APT), pinned **`sops v3.13.3`** from GitHub Releases (not in Ubuntu 26.04 APT; binary SHA-256 `e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b`, verified via Sigstore `sops-v3.13.3.checksums.sigstore.json` / Rekor), and pinned **`gitleaks v8.30.1`** from GitHub Releases (**not** Ubuntu APT's stale `8.16.0-1build2`; tarball SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, binary SHA-256 `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509`; verify `gitleaks git` / `gitleaks dir` CLI flags against `v8.30.1`). Pass `--disable-version-check` (or `SOPS_DISABLE_VERSION_CHECK=true`) on `sops --version` in scripts/tests.
- Scope `boron`'s GitHub deploy key alias in `~/.ssh/config` from `Host github.com` to `Host github-homelab2`, update `~/homelab` `origin` to `git@github-homelab2:wintermelons/homelab2.git`, and verify `ssh -T git@github-homelab2`.
- Expand `~/homelab/.gitignore` to block `.env`, `.env.*`, `*.env`, `.envrc`, `*.key`, `*.pem`, `*.crt`, `*.p12`, `*.pfx`, `*.jks`, `*[Kk][Ee][Yy]*.txt`, `keys.json`, `*.age`, `*.decrypted`, `*.decrypted.*`, `*.db`/`*.sqlite`/`*.sqlite3` (+ `-wal`/`-shm`/`-journal` sidecars), `*.log`, `*.log.*`, `logs/`, `*.bak`, `*.bak-*`, `*.bak.*`, `*.swp`, `*.swo`, `*.tmp` *(do not ignore `config.json` or `*.json`)*.
- Add a GitHub **branch ruleset on `main`** blocking force-push and branch deletion by `boron`'s deploy key.
- **Exit gate:** `sops --version --disable-version-check`, `age --version`, `gitleaks version` verified; `ssh -T git@github-homelab2` succeeds; `.gitignore` hardened; `main` ruleset active on GitHub. *(No push required in Phase 0; wait for human approval before Phase 1.)*

### Phase 1 — Vault, Public Topology, Guardrails & Deploy Pipeline
- Generate `age` keypair (`~/.config/sops/age/keys.txt`, mode `600`) **without printing or reading the private key into agent chat/stdout**; link the file path directly to the operator to save out-of-band and pause for backup confirmation.
- Create `.sops.yaml` and populate `secrets.sops.yaml` (including `leak_check.denylist` for third-party/location privacy strings, full `frigate` schema with `genai_api_key`/ONVIF/HTTP-FLV passwords & IPs, and neutral key names).
- Author comprehensive public `topology.yaml` (migrating 100% of non-secret operational metadata from `~/homelab-topology.yaml`, using portable `~/` paths).
- Build `scripts/secret` (`keys`, `exists`, `get-ns`, `exec`, in-memory stdin `set`, `get`, `edit`), `scripts/check-leaks.py` (dead-simple mechanical vault-aware scanner scanning 100% of repo files including `scripts/check-leaks.py` and `LICENSE` + `--file` for `commit-msg`, zero file skips and zero key exceptions, loading `leak_check.denylist` from SOPS, delegating generic token regexes to `gitleaks`), `.githooks/{commit-msg,pre-commit,pre-push}`, `deploy-manifest.yaml`, `scripts/deploy.py` (`--check`/`--validate`/`--apply`), and unit tests under `tests/`.
- **Exit gate:** `python3 -m unittest discover -s tests` passes 100%; `scripts/check-leaks.py` passes cleanly (including scanning `scripts/check-leaks.py` itself); planted secret test is blocked across working tree (`pre-commit`), commit message (`commit-msg`), and commit-range history (`pre-push` via `gitleaks`); `sops -d` integrity check fails closed on tampered vault; `deploy.py --validate` runs cleanly in verified tmpfs; operator confirms `age` key backup before Phase 2.

### Phase 2 — Env-Native Migration & Parity Verification
- Pre-migrate `cloudflare-ddns` to pinned `favonia/cloudflare-ddns` (verify token `Zone:Zone:Read`, set `IP6_PROVIDER=none`, `TTL=300`, `PROXIED=false`, verify live DDNS update, delete legacy `config.json`).
- Scrub the 3 Python scripts (`__file__`-relative for `generate-dashboards.py`/`install-mods.py`; env vars or `/home/*/...` discovery for root-run `collect-node-textfiles.py`) and all remaining hardcoded IPs/domains/home paths (`GF_SERVER_ROOT_URL`, `JELLYFIN_ADDRESS`, `HOMEPAGE_ALLOWED_HOSTS`, `services.yaml`, `homelab-alerts.yml`, `generate-dashboards.py`, 6 legacy `homepage.href` labels on `chlorine`).
- Import scrubbed HLDs (`docs/gitops-hld.md`, `docs/monitoring-hld.md` — updating the 3 stale public-Homepage references in `homelab-monitoring-hld.md` before import), common Alloy configs (`config-docker.alloy` + `config-host.alloy` + `alloy-env.conf` drop-in + `prometheus-node-exporter.default`), and hosts sequentially: **`boron` → `chlorine` → `fluorine` → `titanium` → `caffeine`**.
  - On `boron/monitoring`: wire shared `&lan_hosts` `extra_hosts:` on `prometheus` + `blackbox-exporter` + `json-exporter`, mount `file_sd_configs` at `/etc/prometheus-sd/public-https.yml`, pin Alertmanager secret mounts to `1000:1000` `0400`, verify Alertmanager Discord + Healthchecks live delivery, and remove legacy `render-alertmanager.py` and duplicate `monitoring/scripts/collect-node-textfiles.py`.
  - On `chlorine`: remove `recyclarr.yml.v7.bak` (do not import); verify `arr` deploys before `monitoring`.
  - On `fluorine`: normalize `valheim/docker-compose.yml` to `0644` once `SERVER_PASS` moves to `.env`; test `sudo` per-file sync of `bepinex/*.cfg` and `player_count == 0` guard.
  - On `caffeine`: keep functional camera/zone names intact; strip credentials, IPs, commented-out credentials, and OPSEC-sensitive comments from `config.yaml`, wire `extra_hosts:` for `onvif.host` + `{FRIGATE_*}` for `genai.api_key`/ONVIF/streams; keep `caffeine`'s local monitoring agents deferred until the interactive `sudo` session tracked in `~/homelab-todo.md`.
- **Exit gate:** `deploy.py --host all --check` reports zero drift; `24/24` Prometheus targets `UP`; only `Watchdog` active in Alertmanager; Jellyfin public, Valheim, Frigate, and tailnet Homepage all verified healthy.

### Phase 3 — First Push, Skill Update & Retire Old Topology
- Run full `scripts/check-leaks.py` + `gitleaks git --redact --no-banner` + `gitleaks dir --redact --no-banner`; stage/commit locally (SSH-signed + `Assisted-by: Antigravity`) and **STOP for manual operator review & explicit approval before running `git push origin main`**.
- After explicit operator approval, push to `wintermelons/homelab2`.
- Update `~/.gemini/config/skills/homelab-ops/SKILL.md` (new GitOps workflow + scrub IP/domain from frontmatter) and update stale `~/homelab-topology.yaml` references in `~/homelab-todo.md` and `~/homelab-journal.md`.
- Retire `~/homelab-topology.yaml` once `topology.yaml` + `secrets.sops.yaml` parity is confirmed, and log the rollout in `~/homelab-journal.md`.
- **Exit gate:** Clean public repo on GitHub with Verified signed commits, zero leak findings, and zero drift.

### Phase 4 — Architecture Simplification to Ansible + SOPS & E2E Verification *(Completed 2027-01-01)*
- Installed `ansible` (`13.1.0+dfsg-1ubuntu1`, `ansible-core 2.20.1`, bundled `community.sops 2.2.7`) on `boron`.
- Retired `scripts/deploy.py` (2,421 lines), `deploy-manifest.yaml` (922 lines), and `tests/test_deploy.py` (1,568 lines), replacing them with standard Ansible (`ansible.cfg`, `inventory.yml`, `deploy.yml` with `--tags verify`) and an opt-in non-destructive full-cycle E2E drill (`e2e-drill.yml`).
- Simplified `scripts/secret` (725 → 237 lines) and `tests/test_secret.py` (829 → 128 lines) to the 4 agent-needed primitives (`keys`, `get-ns`, `exec`, stdin `set`), leaving interactive editing to raw `sops`.
- **Exit gate:** Net **~5,000+ lines removed**; live handler smoke tests (`promtool`, `amtool`, `alloy validate` + reloads) passed; `ansible-playbook deploy.yml --tags verify` passed; full 5-host `e2e-drill.yml` passed (`12/12` `.env`/`alloy.env` SHA-256 + `0600` parity after `.e2e-backup` regen, `17/17` containers + `4/4` Alloy daemons cold-relaunched, `24/24` Prometheus targets `UP`, only `Watchdog` active).
