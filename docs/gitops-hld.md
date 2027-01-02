# Homelab GitOps & Encrypted Secrets — High-Level Design (HLD)

**Status:** Live (Rev 3.1 — First-Principles Architecture)  
**Date:** 2027-01-02  
**Target Repository:** `https://github.com/wintermelons/homelab2` (Public)  
**Local Workspace:** `~/homelab` (on `boron`)  
**Related Docs:** [`docs/monitoring-hld.md`](monitoring-hld.md) | [`topology.yaml`](../topology.yaml) *(host-local ops logs `~/homelab-todo.md` & `~/homelab-journal.md` stay on `boron` outside Git)*

---

## 1. First Principles: The Four Irreducible Problems

This repository manages a 5-host Linux homelab (`boron`, `chlorine`, `fluorine`, `caffeine`, `titanium`) from a **public** GitHub repository (`wintermelons/homelab2`) without leaking private values or maintaining bespoke infrastructure tooling.

Reduced to first principles, a public homelab GitOps system only has **four irreducible jobs**. Every piece of this architecture exists to solve one of them using the simplest standard primitive that fits:

| # | Irreducible Problem | Chosen Primitive | Why This Primitive |
| :--- | :--- | :--- | :--- |
| **1** | **Store secrets encrypted in public Git** | **SOPS + `age`** (`secrets.sops.yaml`) + public [`topology.yaml`](../topology.yaml) | Plaintext neutral keys with per-value AES-256-GCM encryption; readable diffs, single ~70-char recovery key, zero daemon or SaaS lock-in. |
| **2** | **Prevent leaks to Git and LLM/agent context** | Mechanical [`scripts/check-leaks.py`](../scripts/check-leaks.py) + `gitleaks` + `.githooks/` + minimal [`scripts/secret`](../scripts/secret) | Multi-layer commit/push gating against every vaulted value + zero-stdout agent CLI (`keys`, `get-ns`, `exec`, stdin `set`) covering the gaps in raw `sops`. |
| **3** | **Sync configs & `.env`s to 5 hosts, reloading only what changed** | **Env-native static configs** + **Ansible + `community.sops`** (`deploy.yml`, `inventory.yml`) | Zero `.tmpl` config files; standard SSH/local transport, `--check --diff`, `no_log: true`, `become` sudo, and targeted handlers every human and agent knows. |
| **4** | **Prove live configs and services actually work** | Two-tier verification: **`deploy.yml --tags verify`** + opt-in **[`e2e-drill.yml`](../e2e-drill.yml)** | Fast `<10s` zero-downtime live checks for routine deploys, plus a non-destructive `.e2e-backup` env-regeneration & cold-relaunch drill for full-stack proof. |

### Core Boundaries & Invariants
- **Public Structure, Private Values:** Anyone browsing `wintermelons/homelab2` sees hostnames, hardware specs, ports, pinned Docker Compose stacks, monitoring/alerting rules, Grafana dashboards, HLDs, and automation — **never** passwords, API keys, webhooks, `network.domain`, Tailscale tailnet names, LAN/Tailscale IPs, MAC addresses, or third-party/location privacy details (`leak_check.denylist`). *(The repository slug `wintermelons/homelab2` and owner Linux username `david` are public; configs and scripts still use portable `~/` and `__file__`-relative paths.)*
- **Config vs. State Boundary:** Git tracks **declarative configuration**, public architecture docs, and encrypted secrets. Stateful binary data (Nginx Proxy Manager SQLite DB & Let's Encrypt keys, `*arr`/Jellyfin/Frigate DBs, Frigate ONNX models & Tailscale certs, Valheim world saves, Prometheus/Loki TSDBs) stays out of Git and is covered by the separate encrypted off-site backup project tracked in `~/homelab-todo.md`.
- **Single Source of Truth:** Public `topology.yaml` + encrypted `secrets.sops.yaml` are authoritative for fleet inventory and credentials. High-level architecture docs (`docs/*-hld.md`) live in Git; personal operational logs (`~/homelab-journal.md`, `~/homelab-todo.md`) stay local on `boron` outside Git, while Git commit history serves as the public change log.
- **Deterministic Rollbacks:** Every container image across the fleet is pinned to an exact SemVer tag, commit SHA, or digest (never `:latest` or `:stable`), so rolling back a broken config change is `git revert` + `ansible-playbook deploy.yml`.

---

## 2. System Architecture & Repository Layout

```mermaid
flowchart TB
    subgraph External["Off-Site / Public"]
        GH["GitHub (Public): wintermelons/homelab2\nEnv-Native Configs, Pinned Compose, Rules, Dashboards,\nHLDs (docs/), topology.yaml, secrets.sops.yaml (ciphertext)"]
        PM["Password Manager + Verified Offline Backup\n(Single age private key ~70 chars)"]
    end

    subgraph Boron["boron — Control Plane & Orchestrator"]
        AGE["~/.config/sops/age/keys.txt\n(mode 600, OUTSIDE repo)"]
        LOCAL_DOCS["Local Ops Logs (OUTSIDE repo)\nhomelab-journal.md, homelab-todo.md, ~/AGENTS.md"]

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
    AGE -->|"In-memory decrypt (no_log)"| ANSIBLE
    AGE -->|"Zero-stdout agent CLI / leak scan"| SCRIPTS
    VAULT --> ANSIBLE
    VAULT --> SCRIPTS
    CFGS --> ANSIBLE
    ANSIBLE -->|"Local .env + sync + handlers + verify"| B_LIVE
    ANSIBLE -->|"SSH + sudo + handlers"| C_LIVE
    ANSIBLE -->|"SSH + sudo + Valheim guard"| F_LIVE
    ANSIBLE -->|"SSH (caffeine-system opt-in -K)"| CAF_LIVE
    ANSIBLE -->|"SSH + sudo + Alloy validate"| T_LIVE

    Repo -->|"check-leaks.py + gitleaks"| HOOKS
    HOOKS -->|"git push (main ruleset)"| GH
```

### Repository Layout (`~/homelab/`)

```text
~/homelab/
├── .agents/skills/homelab-ops/SKILL.md # Versioned 5-step operational runbook for coding agents
├── .githooks/                          # Tracked Git hooks (enabled via git config core.hooksPath .githooks)
│   ├── commit-msg                      # check-leaks.py --repo "$ROOT" --file "$1"
│   ├── pre-commit                      # check-leaks.py + gitleaks git --pre-commit --staged
│   └── pre-push                        # check-leaks.py + gitleaks git --log-opts="<remote>..<local>"
├── .gitignore                          # Blocks .env*, keys/certs, DBs (+ WAL/SHM/journal), logs, *.bak*, temp files
├── .sops.yaml                          # SOPS creation rules (public age1... recipient only)
├── AGENTS.md                           # Repository-level GitOps invariants for coding agents
├── README.md                           # Public architecture overview & quick-start commands
├── LICENSE
├── topology.yaml                       # Public fleet inventory (100% non-secret ops metadata + secret_ref pointers)
├── secrets.sops.yaml                   # SOPS + age encrypted KV vault (plaintext neutral keys, AES256-GCM values)
├── ansible.cfg                         # Ansible defaults, inject_facts_as_vars=False, SSH pipelining
├── inventory.yml                       # 5-host fleet inventory (uses ~/.ssh/config aliases; zero IPs) + compose_dirs
├── deploy.yml                          # Fleet deployment playbook (community.sops + handlers + --tags verify)
├── e2e-drill.yml                       # Opt-in non-destructive E2E drill (.e2e-backup -> regen -> cold-relaunch -> verify)
├── docs/
│   ├── gitops-hld.md                   # This document
│   └── monitoring-hld.md               # Monitoring, logging & alerting HLD
├── common/
│   ├── docker/common.yml               # Shared Compose defaults (synced to ~/common.yml on boron & chlorine)
│   ├── alloy/                          # config-docker.alloy & config-host.alloy (sys.env + log redaction)
│   └── systemd/                        # alloy-env.conf, node-exporter defaults, textfile collector unit/timer/script
├── hosts/
│   ├── boron/                          # cloudflare-ddns, homepage, nginx, monitoring, system/
│   ├── chlorine/                       # arr (+ recyclarr), jellyfin, monitoring, system/
│   ├── fluorine/                       # valheim (+ 17 bepinex/*.cfg + install-mods.py), monitoring
│   ├── caffeine/                       # nvr (frigate compose + config.yaml), system/ (disable-uas.conf + notes)
│   └── titanium/                       # README.md (non-Docker host; inherits common systemd + config-host.alloy)
├── scripts/
│   ├── secret                          # Minimal 237-line zero-stdout SOPS wrapper (keys, get-ns, exec, set)
│   └── check-leaks.py                  # Mechanical 169-line vault-aware leak scanner + fail-closed SOPS MAC audit
└── tests/
    ├── test_check_leaks.py             # Unit tests: SOPS MAC audit, mechanical matching, real .githooks end-to-end
    └── test_secret.py                  # Unit tests: keys, get-ns allowlist, exec env injection, stdin set
```

---

## 3. Job 1: Secret Vault (`SOPS` + `age`) & Public Inventory (`topology.yaml`)

### Key Management
- **Algorithm:** `age` (X25519 + ChaCha20-Poly1305) wrapping SOPS per-value `AES256_GCM` data keys.
- **Public key (`age1...`):** Committed in [`.sops.yaml`](../.sops.yaml).
- **Private key (`AGE-SECRET-KEY-1...`):** Stored strictly outside Git in:
  1. `boron`: `~/.config/sops/age/keys.txt` (`mode 0600`). Ansible (`deploy.yml`) and `scripts/secret` run unprivileged (never under `sudo`), elevating only individual root-owned file installs via `become: true`.
  2. Off-site recovery: password manager + verified offline copy.
- **Silent backup verification (never touches disk or bash history):**
  ```bash
  read -rs SOPS_AGE_KEY && printf '%s\n' "$SOPS_AGE_KEY" | age-keygen -y && SOPS_AGE_KEY="$SOPS_AGE_KEY" sops -d secrets.sops.yaml >/dev/null; unset SOPS_AGE_KEY
  ```

### Vault Schema (`secrets.sops.yaml`)
All values are encrypted; key names stay plaintext and **neutral** (no physical room names or identifying strings). Only genuine secrets and private identifiers live in the vault (generic default usernames like `admin` live in public config/playbook until rotated off defaults per `~/homelab-todo.md`), allowing `scripts/check-leaks.py` to scan **every** vaulted value uniformly with zero key exceptions:

| Namespace | Encrypted Keys |
| :--- | :--- |
| **`network`** | `domain` *(FQDN with TLD)*, `tailnet_domain`, `lan_subnet`, `gateway_ip` |
| **`hosts.<name>`** | `lan_ip`, `mac`, `tailscale_ip` (where applicable), `poe_subnet` / `poe_ip` (`caffeine`) |
| **`router`** | `admin_password` *(unique 20-char password, decoupled from NZBGet)* |
| **`cloudflare`** | `api_token` *(`Zone:Zone:Read` + `Zone:DNS:Edit`)*, `zone_id` |
| **`monitoring`** | `grafana_admin_password`, `discord_alerts_webhook`, `healthchecks_watchdog_url` |
| **`media`** | `jellyfin_exporter_api_key`, `radarr_api_key`, `sonarr_api_key`, `bazarr_api_key`, `prowlarr_api_key`, `nzbget_control_user`, `nzbget_control_pass`, `nzbget_restricted_user`, `nzbget_restricted_pass`, `usenet_credentials_sheet_id` |
| **`valheim`** | `server_name`, `world_name`, `server_pass` |
| **`frigate`** | `genai_api_key`, neutral-named camera IPs (PoE + LAN), camera stream/ONVIF passwords |
| **`leak_check`** | `denylist` *(encrypted list of private third-party/location strings loaded in memory by `scripts/check-leaks.py`)* |

### Public Fleet Inventory (`topology.yaml`)
[`topology.yaml`](../topology.yaml) is the single source of truth for all non-secret operational metadata, referencing private values strictly via `secret_ref:` pointers:
- **`tooling`**: pinned `age`, `sops`, `gitleaks`, and `ansible` (`community.sops`) versions and install sources on `boron`.
- **`router`**: TP-Link Archer AX55 model, firmware, encrypted LuCI API protocol notes & endpoints, `reboot_schedule`, port-forwarding table, and DHCP reservations (`secret_ref`).
- **`public_ingress`**: Cloudflare DDNS record layout, Nginx Proxy Manager proxy hosts (`default-site: 444`; only Jellyfin public on HTTPS, Valheim public on UDP 2456–2457), and Tailscale Serve tailnet-only routes (`boron` Homepage, `caffeine` Frigate).
- **`ssh`**: `user: david`, key inventory (`id_ed25519`, repo-scoped `id_ed25519_github_homelab2`, `id_ed25519_github_signing`), `~/.ssh/config` aliases, and per-host passwordless-vs-interactive `sudo` matrix.
- **`monitoring` & `hosts.<name>`**: hardware, OS, timezone, hardening state, native agents, Tailscale posture, pinned container inventory, Usenet/Prowlarr metadata, Valheim modifiers/mods, and `caffeine` kernel/modprobe/storage tweaks.

---

## 4. Job 2: Zero-Leak Guardrails & Agent Secret CLI

### Why `scripts/secret` Exists (and Why It Is Minimal)
External tools (Ansible `community.sops`, humans running `sops secrets.sops.yaml`) consume the standard SOPS vault directly. However, **raw `sops` has three sharp edges for AI coding agents** doing ad-hoc operations (e.g., querying router, Cloudflare, or `*arr` APIs):
1. `sops -d` dumps the entire decrypted vault into stdout (straight into LLM context and transcripts).
2. `sops exec-env` only works on flat key-value files, not nested YAML (`media.radarr_api_key`).
3. `sops --set` passes secret values in process `argv` (exposing them in shell history and `/proc/<pid>/cmdline`).

[`scripts/secret`](../scripts/secret) (~237 lines) solves strictly those gaps with **4 subcommands**:
- `./scripts/secret keys` — lists sorted leaf dot-paths without decrypting.
- `./scripts/secret get-ns <namespace>` — prints allowlisted non-credential namespaces (`network`, `hosts`, `hosts.<name>`) as JSON; credential namespaces are hard-denied.
- `./scripts/secret exec -e VAR=dot.path [...] -- <cmd ...>` — decrypts requested keys in memory and injects them into `<cmd>`'s child environment (zero stdout from wrapper).
- `./scripts/secret set <dot.path>` — reads value from stdin (refusing TTY/empty), updates YAML in memory, re-encrypts via `sops --encrypt /dev/stdin`, and atomically replaces `secrets.sops.yaml`.
- For manual human editing or ad-hoc inspection, run `sops secrets.sops.yaml` directly.

### Multi-Layer Secret Leak Prevention

| Layer | Mechanism | What It Catches |
| :--- | :--- | :--- |
| **1. Structural** | Live `.env` / `alloy.env` files live outside `~/homelab/`; strict [`.gitignore`](../.gitignore) blocks `.env*`, key/cert/keystore files, SQLite DBs (+ WAL/SHM/journal sidecars), logs, `*.bak*`, and temp files *(never ignoring `config.json` or `*.json`)*. | Prevents runtime secrets, DBs, logs, and editor backups from entering the working tree. |
| **2. Mechanical Vault-Aware Scanner** | [`scripts/check-leaks.py`](../scripts/check-leaks.py) (169 lines) decrypts `secrets.sops.yaml` in memory (fail-closed) and scans **100%** of tracked & non-ignored repo files (**including itself and `LICENSE`**, zero file skips) plus `--file <path>` for `commit-msg`, matching filenames and lines case-insensitively (plus MAC `:` ↔ `-` swap and `%`-decoding) against **every** vaulted value and `leak_check.denylist` (zero key exceptions, zero secret echo). | Catches custom passwords, private IPs, domains, MACs, and denylisted privacy terms across 100% of the repo with small, human-auditable code. |
| **3. Fail-Closed Vault Integrity Audit** | `scripts/check-leaks.py` parses `secrets.sops.yaml`, rejects YAML comments/anchors/tags and any unencrypted leaf or list item, and runs `sops --decrypt` to verify cryptographic MAC integrity. | Blocks committing partially encrypted, commented, corrupted, or plaintext `secrets.sops.yaml`. |
| **4. Generic Secret Scanner** | Pinned `gitleaks v8.30.1` (`--pre-commit --staged` on `pre-commit`; `--log-opts="<remote>..<local>" --platform github` on `pre-push`). *(Note: `gitleaks v8.30.1` flags `key: age1...` comments as `generic-api-key` — avoid `key: age1...` comments in docs/configs.)* | Independent engine catching brand-new tokens/keys not yet in the vault. |
| **5. Automated Git Hooks** | Tracked `.githooks/{commit-msg,pre-commit,pre-push}` (`git config core.hooksPath .githooks`). | Enforces Layers 2–4 automatically on every commit message, commit, and push. |
| **6. GitHub Server-Side Guardrails** | GitHub Secret Scanning + Push Protection + `main` branch ruleset blocking force-push and deletion by `boron`'s deploy key. | Server-side safety net for provider tokens and history immutability *(~75% of vault items are custom passwords/IPs/32-hex keys, making Layers 1–5 primary)*. |

---

## 5. Job 3: Env-Native Configs & Ansible Fleet Deployment

### Env-Native Strategy (Zero Config Templates)
Every checked-in config file is the **real, static, directly runnable config** — no `.tmpl` files and no config-rendering scripts. The **only** runtime artifacts derived from `secrets.sops.yaml` are mode-`0600` per-stack `.env` files and `/etc/alloy/alloy.env`, rendered outside the repo by Ansible (`no_log: true`):

| App / Config | How `.env` Feeds It (No Generated Configs) | Verified Constraints & Gotchas |
| :--- | :--- | :--- |
| **All `docker-compose.yml` stacks** | Images pinned to exact SemVer/commit/digest tags. Multi-service stacks (`boron/monitoring`, `chlorine/arr`, `chlorine/monitoring`) scope secrets per service via explicit `${VAR}` `environment:` allowlists (never blanket `env_file:` across unrelated services). | `boron` & `chlorine` use `extends: file: ../common.yml`; `deploy.yml` syncs `common/docker/common.yml` → `~/common.yml`, and `--tags verify` runs `docker compose config --quiet` on all 10 live stacks. |
| **Cloudflare DDNS** (`favonia/cloudflare-ddns:1.18.0`, `boron`) | 100% `.env`-driven (`CLOUDFLARE_API_TOKEN`, `DOMAINS`), bridge network, read-only rootfs, user `1000:1000`, `cap_drop: ALL`. | Explicitly sets `IP6_PROVIDER=none`, `TTL=300`, `PROXIED=false`. Token requires `Zone:Zone:Read` + `Zone:DNS:Edit`. Updates only the `homelab` `A` record (`jellyfin`/`valheim` CNAMEs untouched). |
| **Homepage** (`v2.11.0`, `boron`) | LAN/Tailscale-only (`tailscale serve` HTTPS + LAN `:3000`; public NPM proxy disabled). `.env` feeds `HOMEPAGE_ALLOWED_HOSTS` and `HOMEPAGE_VAR_*` for `services.yaml`/`bookmarks.yaml`. | Homepage runs `js-yaml.load()` **before** `{{HOMEPAGE_VAR_*}}` substitution — always quote YAML scalars starting with `{{`. Never `--delete` `~/homepage/config/` (contains runtime `logs/`). |
| **Frigate** (`v0.16.3`, `caffeine`) | `.env` feeds `FRIGATE_*` vars (`go2rtc.streams`, `ffmpeg.inputs`, `onvif.password`, `genai.api_key`); Compose `extra_hosts:` maps LAN camera hostnames (`reolink`, `amcrest-wifi`). | `onvif.host` is plain `str` (not `EnvString`), so it relies on `extra_hosts:`; `go2rtc.streams` uses `{FRIGATE_*}` via Python `str.format()` (keep camera passwords free of `{`/`}` and unquoted `$`). |
| **Alertmanager** (`v0.35.1`, `boron`) | Static `alertmanager.yml` uses `webhook_url_file` & `url_file` mounted via Compose `secrets: { environment: ... }` (`uid: "1000"`, `gid: "1000"`, `mode: 0400`), plus `--web.external-url` and inline `configs: content:` for `grafana.url`. | **Compose `v2.40.3` quirks:** (1) Standalone Compose injects `secrets:`/`configs:` via `CopyToContainer` (default `0444` unless `mode: 0400` is set). (2) `ServiceHash` ignores changed secret/inline-config values, so `deploy.yml` runs `--force-recreate --no-deps alertmanager prometheus` on monitoring `.env` edits. |
| **Prometheus** (`v3.17.0`, `boron`) | Static `prometheus.yml` scrapes hostnames (`boron`, `chlorine`, `fluorine`, `titanium`, `caffeine`, `router`) resolved via shared `&lan_hosts` `extra_hosts:` on **`prometheus`, `blackbox-exporter`, AND `json-exporter`**; public HTTPS Blackbox probe uses `file_sd_configs` at `/etc/prometheus-sd/public-https.yml` via inline `configs: content:`. | Delegated probes are resolved by `blackbox-exporter` and `json-exporter`, not Prometheus (all 3 need `extra_hosts:`). Mount `file_sd_configs` outside `/etc/prometheus` so `./prometheus:/etc/prometheus:ro` does not shadow it. |
| **Recyclarr** (`v8.8.1`, `chlorine`) | Static `recyclarr.yml` uses native `!env_var` for Radarr/Sonarr API keys (`base_url` uses Docker DNS `radarr:7878` / `sonarr:8989`). | Copied directly by Ansible without reparsing YAML (avoiding PyYAML `!env_var` tag issues). |
| **Grafana Alloy** (`v1.23.0`, Fleet) | Static `common/alloy/config-docker.alloy` (`boron`, `chlorine`, `fluorine`) and `config-host.alloy` (`titanium`) use `sys.env("LOKI_URL")` + `sys.env("HOSTNAME")` and a `loki.process` `stage.replace` redaction filter on both Docker and `journald` pipelines. | Packaged `alloy.service` runs as `User=alloy`; drop-in `/etc/systemd/system/alloy.service.d/env.conf` adds `EnvironmentFile=/etc/alloy/alloy.env` (`root:root`, `0600`, read by systemd as root before dropping privileges). `alloy.env` changes require `daemon_reload` + `restart` (`SIGHUP` does not re-read `EnvironmentFile`). |
| **Python Helper Scripts** | `generate-dashboards.py` and `install-mods.py` use `Path(__file__).resolve().parent`; root-run `collect-node-textfiles.py` uses explicit discovery (never `Path.home()`). | Portable across hosts and safe under `sudo` / systemd root execution. |

### Ansible Deployment (`ansible.cfg`, `inventory.yml`, `deploy.yml`)

```bash
ansible-playbook deploy.yml --check --diff                  # Fleet-wide read-only drift check
ansible-playbook deploy.yml --limit boron --tags monitoring # Apply a single host/service
ansible-playbook deploy.yml --limit fluorine -e force=true  # Override Valheim active-player guard
ansible-playbook deploy.yml --limit caffeine --tags caffeine-system -K  # Interactive sudo target
```

Key design properties:
- **In-Memory SOPS Decryption & Zero-Leak Diffs:** Play 1 runs `community.sops.load_vars` (`no_log: true`, aliased cleanly to `secrets` in `inventory.yml` with `inject_facts_as_vars = False` for Ansible 2.24+ compatibility). Every `.env` / `/etc/alloy/alloy.env` task sets `mode: "0600"` and `no_log: true` so `--check --diff` detects drift without printing secrets.
- **Zero IPs in Git:** [`inventory.yml`](../inventory.yml) uses `~/.ssh/config` host aliases (`chlorine`, `fluorine`, `titanium`, `caffeine`; `boron` uses `ansible_connection: local`) with `BatchMode=yes` and SSH pipelining in [`ansible.cfg`](../ansible.cfg).
- **Stateful Directory Safety:** Explicit `copy` tasks (and targeted `with_fileglob` for `homepage/config/*.yaml` and `bepinex/*.cfg`) never disturb co-located stateful files (`frigate.db`, ONNX models, `recyclarr/{state,repositories}`, `bepinex/plugins/`, NPM `data/`/`letsencrypt/`). `ansible.posix.synchronize` with `delete: true` (`checksum: true`, `times: false`) is restricted strictly to pure config leaf directories (`prometheus/rules/`, `loki/rules/fake/`, `grafana/provisioning/dashboards/json/`).
- **Targeted Handlers & Pre-Reload Validation:** Handlers fire only when files change:
  - `env HOSTNAME={{ inventory_hostname }} LOKI_URL=http://127.0.0.1:3100/loki/api/v1/push alloy validate %s` validates `/etc/alloy/config.alloy` before installation (prefixed with `env` because Ansible executes `validate:` without a shell).
  - `docker exec prometheus promtool check config` and `docker exec alertmanager amtool check-config` run immediately before `POST /-/reload`.
  - `boron` monitoring `.env` changes trigger `--force-recreate --no-deps alertmanager prometheus`.
  - `fluorine` Valheim changes trigger a handler querying `http://<fluorine>:8080/status.json` (parsed via `from_json`, since the endpoint omits `Content-Type: application/json`) and aborting if `player_count > 0` unless `-e force=true`.
  - `caffeine`'s interactive-sudo system file (`/etc/modprobe.d/disable-uas.conf`) is tagged `[never, caffeine-system]` so unattended fleet runs never hang waiting for a sudo password.

---

## 6. Job 4: Two-Tier End-to-End Verification

Docker Compose `.env` files and systemd `EnvironmentFile` (`/etc/alloy/alloy.env`) are **only read at container creation / service startup**, never by already-running processes. Verification therefore splits naturally into two tiers:

### Tier 1 — Routine Zero-Downtime Verification (`<10s`)
```bash
ansible-playbook deploy.yml --tags verify
```
Runs `[never, verify]` plays in [`deploy.yml`](../deploy.yml) across all 5 hosts with zero restarts:
- Validates `/etc/alloy/config.alloy` via `alloy validate` on all 4 monitored hosts.
- Validates all 10 Docker Compose stacks (`docker compose config --quiet`) against their live `.env` and `../common.yml` files.
- Runs `promtool check config` and `amtool check-config` inside the live containers.
- Asserts **all 24/24** Prometheus targets are `UP` and **only `Watchdog`** is active in Alertmanager.
- Asserts HTTP `200` on Homepage, Jellyfin (`/health`), Frigate, and Valheim (`/status.json` with valid `player_count` schema).

### Tier 2 — Non-Destructive Full-Cycle E2E Drill (`~2m`, Planned Brief Downtime)
```bash
ansible-playbook e2e-drill.yml -e confirm_downtime=true
```
Opt-in playbook ([`e2e-drill.yml`](../e2e-drill.yml)) guarded by `-e confirm_downtime=true` and the Valheim active-player check, proving both **byte-for-byte env regeneration** and **cold service launch**:
1. **Snapshot & Non-Destructive Backup:** Records SHA-256 checksums & `0600` modes of all 12 live `.env` / `/etc/alloy/alloy.env` files (zero secret output), records pre-drill container `StartedAt` and Alloy `ActiveEnterTimestamp`, fails closed if any leftover `.e2e-backup` exists, and atomically moves (`mv`) all 12 files to sibling `.e2e-backup` files.
2. **Unmodified Deploy:** Imports and runs the real [`deploy.yml`](../deploy.yml) to regenerate every env file from `secrets.sops.yaml` and fire handlers.
3. **Byte-for-Byte Parity & Cleanup Gate:** Asserts all 12/12 regenerated files match their pre-drill SHA-256 checksum and `0600` mode. `.e2e-backup` files are deleted **only after all 12 assertions pass** — if anything fails or drifts, originals remain untouched on disk for immediate diffing or `mv` rollback.
4. **Cold Relaunch & Live Convergence:** Force-recreates all 17 `.env`-backed containers (`cloudflare-ddns`, `homepage`, `nginx`, `prometheus`, `alertmanager`, `grafana`, `blackbox-exporter`, `json-exporter`, `recyclarr`, `exportarr-*`, `nzbget-exporter`, `jellyfin-exporter`, `valheim`, `frigate`), verifies every container and all 4 Alloy daemons launched with newer start timestamps, and waits until all 24/24 Prometheus targets are `UP`, Alertmanager has only `Watchdog`, Homepage/Jellyfin/Frigate/Valheim return HTTP `200`, and `cloudflare-ddns` logs show clean auth.

---

## 7. Day-to-Day Agent & Operator Workflow

Repository invariants live in [`AGENTS.md`](../AGENTS.md) and the full operational runbook lives in [`.agents/skills/homelab-ops/SKILL.md`](../.agents/skills/homelab-ops/SKILL.md) (complemented by `boron`-local `~/AGENTS.md` outside Git):

1. **Read Before Acting:** Read `~/homelab/topology.yaml`, `~/homelab-todo.md`, and the bottom of `~/homelab-journal.md`.
2. **Zero-Stdout Secret Access:** Prefer `~/.ssh/config` host aliases for SSH, `./scripts/secret get-ns` for non-credential network lookups, and `./scripts/secret exec -e ... -- <cmd>` for authenticated calls (humans edit directly via `sops secrets.sops.yaml`).
3. **Edit in Repo First vs. Out-of-Band (UI / Router):**
   - *Declarative configs:* Always edit inside `~/homelab/` first — never edit only live copies and let Git drift.
   - *Out-of-band state (router LuCI, NPM UI, `*arr`/Jellyfin UI):* Apply live → immediately sync `topology.yaml` / `secrets.sops.yaml` → commit & push.
4. **Test, Diff, Deploy & Verify:** Run `python3 -m unittest discover -s tests` after editing `scripts/`. Run `ansible-playbook deploy.yml --limit <host> --check --diff`, apply with `ansible-playbook deploy.yml --limit <host>`, and confirm green with `ansible-playbook deploy.yml --tags verify`.
5. **Leak-Check, Commit, Push & Log:** Commit inside `~/homelab/` (SSH-signed, `.githooks/` enabled — never `--no-verify`, `Assisted-by: Antigravity` trailer for agent commits), push via `git@github-homelab2:wintermelons/homelab2.git`, and update `boron`-local `~/homelab-journal.md` and `~/homelab-todo.md`.

---

## 8. Disaster Recovery, Rollback & Incident Runbooks

### 8.1 Rollback a Bad Config Change
- **Uncommitted change:** `git checkout -- hosts/<host>/... && ansible-playbook deploy.yml --limit <host>`
- **Committed change:**
  ```bash
  cd ~/homelab
  git log --oneline -n 10
  git revert <bad-commit-sha>          # Reverts config + pinned image tags atomically
  ansible-playbook deploy.yml --limit <host>
  ansible-playbook deploy.yml --tags verify
  git push origin main
  ```
- **Secret-Rotation Revert Warning:** Never blindly `git revert` a commit that rotated an external credential (Cloudflare token, Discord webhook, Healthchecks URL, router/app API key) — revert only config hunks (`git checkout <good-sha> -- hosts/...`) or rotate forward. Also note Grafana applies `GF_SECURITY_ADMIN_PASSWORD` only on initial DB creation; updating an existing DB requires `grafana cli admin reset-admin-password`.

### 8.2 Compromised `age` Key or Public Secret Leak Incident Runbook
Because `wintermelons/homelab2` is **public**, `secrets.sops.yaml` is scrapeable across all Git history and plaintext leaks are harvested within seconds. Neither `git revert`, force-push, nor `sops updatekeys` revokes exposure:
1. **Treat every exposed credential as burned** (if `~/.config/sops/age/keys.txt` is compromised, that means every secret ever committed in any revision of `secrets.sops.yaml`).
2. **Revoke & rotate upstream immediately** (by blast radius): `cloudflare.api_token`, `boron` GitHub deploy & signing keys, `router.admin_password`, `frigate.genai_api_key`, `discord_alerts_webhook` & `healthchecks_watchdog_url`, `grafana_admin_password`, `*arr`/Jellyfin/NZBGet/Frigate credentials, `valheim.server_pass`, and fleet SSH keys (`~/.ssh/id_ed25519`).
3. **Rotate the `age` keypair:** Generate a new key, update `.sops.yaml`, temporarily keep both keys in `~/.config/sops/age/keys.txt` while running `sops updatekeys secrets.sops.yaml`, remove the old key, verify backup in your password manager, and write every rotated credential into `secrets.sops.yaml`.
4. **Deploy, verify & audit:** Run `ansible-playbook deploy.yml && ansible-playbook deploy.yml --tags verify`, push, and audit GitHub/Cloudflare/NPM/router logs.

### 8.3 Rebuild `boron` Alone (Single-Host Failure While Fleet Stays Live)
1. Provision fresh Ubuntu host on `boron` (user `david`, UID `1000`, `NOPASSWD` sudo, `America/Los_Angeles`). If NIC MAC changed, update the router DHCP reservation first (required for `${BORON_IP}:80/443/81` in NPM) and update `hosts.boron.mac` in the vault. Restore `age` key to `~/.config/sops/age/keys.txt` (`chmod 600`) and clone `https://github.com/wintermelons/homelab2.git ~/homelab`.
2. Install control-plane & host packages per `topology.yaml` and `hosts/boron/system/`: Docker/Compose, **`ansible`** (`13.1.0+dfsg-1ubuntu1` via APT, bundling `community.sops`), **`age`** (`1.2.1-1build1` via APT), pinned **`sops v3.13.3`** from GitHub Releases (binary SHA-256 `e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b`, Sigstore-verified), pinned **`gitleaks v8.30.1`** from GitHub Releases (tarball SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, binary SHA-256 `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509` — **do not** install Ubuntu APT's stale `8.16.0`), `prometheus-node-exporter`, `smartmontools`, `alloy` (+ `adm`/`systemd-journal`/`docker` groups), `tailscale`, `python3-yaml`, and `rsync`. Mask sleep targets, apply `/etc/sysctl.d/99-tailscale.conf`, run `git config core.hooksPath .githooks`, and ensure `monitoring_alertmanager_data` is owned `1000:1000`.
3. Delete the dead `boron` node in Tailscale Admin Console (preventing a `boron-1` collision against `HOMEPAGE_ALLOWED_HOSTS`), join Tailscale (`tailscale up --advertise-routes=<lan_subnet>`, disable key expiry, approve route), and run `tailscale serve --bg http://127.0.0.1:3000`.
4. Generate new `boron` SSH keypair and distribute to live hosts (`~/.ssh/authorized_keys` + `~/.ssh/config`). Rotate `boron` GitHub deploy & signing keys and switch `origin` to `git@github-homelab2:wintermelons/homelab2.git`.
5. Restore `boron` stateful backups (NPM `data/` + `letsencrypt/`, Grafana/Prometheus/Loki data, and local ops docs once off-host backups exist), then run `ansible-playbook deploy.yml --limit boron && ansible-playbook deploy.yml --check --diff` before touching remote hosts.

### 8.4 Full Rebuild After Losing All Servers
1. Provision fresh Ubuntu hosts (user `david`, UID `1000`, `NOPASSWD` sudo, `America/Los_Angeles`, SSH keys + `~/.ssh/config`, router DHCP reservations & port forwards per `topology.yaml`).
2. Restore the `age` key to `boron:~/.config/sops/age/keys.txt` (`chmod 600`), clone `wintermelons/homelab2` to `~/homelab` (`git config core.hooksPath .githooks`), and install OS packages per Section 8.3 and `topology.yaml` (`ansible`, `age`, pinned `sops v3.13.3`, pinned `gitleaks v8.30.1`, Docker/Compose, Alloy + groups, node-exporter, smartmontools).
3. Apply host-specific storage/kernel configs documented in Git: `caffeine` Netplan dual-NIC, `/etc/fstab` XFS mounts (`/mnt/nvr_cache`, `/mnt/nvr_storage`), GRUB cmdline + `update-grub` + `update-initramfs -u` + reboot; `chlorine` `/hdd` mount.
4. Restore stateful app data from off-site encrypted backups (NPM SQLite/certs, `*arr`/Jellyfin/Frigate DBs & ONNX models, Valheim worlds). *(If rebuilding bare, sync fresh auto-generated `*arr`/Jellyfin API keys back into `secrets.sops.yaml` and reapply `hosts/chlorine/jellyfin/config-notes.md`.)*
5. Run `ansible-playbook deploy.yml` (on `fluorine`, also run `sudo python3 ~/valheim/install-mods.py` to fetch BepInEx mod DLLs), enable `boron` & `caffeine` `tailscale serve`, and confirm green via `ansible-playbook deploy.yml --tags verify`.

---

## 9. Key Decisions, Trade-offs & Evolution

| Area | Decision | Rejected Alternatives & Why |
| :--- | :--- | :--- |
| **Repo Visibility** | **Public** (`wintermelons/homelab2`) with all secrets, domains, tailnet names, IPs, MACs, and privacy denylist encrypted in the vault. | **Private repo** — goal is a clean public IaC repo with zero leaked private identity or credentials. |
| **Secret Storage** | **SOPS + `age`** (`secrets.sops.yaml` in Git; single `age` private key outside repo + password manager backup). | **`git-crypt`/`transcrypt`** (fail-open filter risk, opaque diffs); **Ansible Vault** (whole-file diffs, Ansible lock-in); **HashiCorp Vault/OpenBao** (chicken-and-egg DR daemon); **SaaS secret managers** (external dependency, not versioned with Git). |
| **Config Parameterization** | **Env-native static configs** + mode-`0600` `.env` / `alloy.env` only, service-scoped Compose `environment:` allowlists, pinned image tags, `tailscale serve` for private UIs. | **`.tmpl` config templates + render scripts** (template indirection & drift); **`:latest` tags** (breaks deterministic `git revert` and DR). |
| **Deployment Engine** | **Standard Ansible + `community.sops`** (`ansible.cfg`, `inventory.yml`, `deploy.yml` with `--tags verify`, plus `e2e-drill.yml`). | **Custom Python deploy engine** (`scripts/deploy.py` + `deploy-manifest.yaml`, ~4,911 lines incl. tests — built initially and retired because it reinvented SSH/local transport, diffs, `no_log`, sudo elevation, and handlers). |
| **Secret Access CLI** | **Minimal 237-line `scripts/secret`** (`keys`, `get-ns`, `exec`, stdin `set`) for zero-stdout agent workflows; raw `sops` for humans. | **725-line defensive wrapper** (unnecessary dual parser, flock, round-trip ceremony, and redundant `exists`/`get`/`edit` subcommands); **raw `sops` alone for agents** (`exec-env` requires flat files, `--set` leaks in argv, `-d` dumps everything into LLM context). |
| **Topology & Ops Docs** | Public `topology.yaml` + scrubbed `docs/*-hld.md` in Git; personal `~/homelab-journal.md` & `~/homelab-todo.md` local on `boron`. | **Duplicate topology files** (inevitable drift); **committing personal journal/to-do** (scrubbing burden; Git history is the public change log). |

### Evolution Summary
- **2026-12-31 → 2027-01-01 (Initial GitOps Rollout):** Locked down public exposure (tailnet-only Homepage, NPM LAN-bound), rotated credentials, pinned all 19 fleet images, stood up SOPS + `age` vault, `topology.yaml`, `check-leaks.py` + `gitleaks` hooks, env-native configs across all 5 hosts (`favonia/cloudflare-ddns`, retired `render-alertmanager.py` and `~/homelab-topology.yaml`), and pushed `wintermelons/homelab2`.
- **2027-01-01 (First-Principles Simplification & E2E Verification):** Retired the custom Python deploy pipeline (`deploy.py`, `deploy-manifest.yaml`, `test_deploy.py`) in favor of standard Ansible + `community.sops` (`deploy.yml`, `inventory.yml`, `ansible.cfg`), trimmed `scripts/secret` (725 → 237 lines) and `test_secret.py` (829 → 128 lines), and added two-tier E2E verification (`deploy.yml --tags verify` + non-destructive `e2e-drill.yml`) — net **~5,100 lines removed** with stronger live verification across all 5 hosts.
