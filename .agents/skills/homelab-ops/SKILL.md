---
name: homelab-ops
description: >-
  Use whenever working on, inspecting, migrating, troubleshooting, or discussing
  the homelab infrastructure, hosts (boron, chlorine, caffeine, fluorine,
  titanium), router (TP-Link Archer AX55), Tailscale subnet routing, Cloudflare
  DNS/DDNS, GitOps repo (~/homelab), SOPS/age secrets, Ansible deploy.yml,
  monitoring (Prometheus, Alertmanager, Loki, Grafana, Alloy), or Docker
  services (nginx / Nginx Proxy Manager, homepage, cloudflare-ddns, jellyfin,
  radarr, sonarr, bazarr, prowlarr, nzbget, recyclarr, valheim, frigate).
  Ensures agents follow the GitOps workflow, use zero-stdout secret access, and
  deploy, validate, and commit safely.
---

# Homelab Operations & GitOps Workflow

Follow this 5-step workflow whenever working on homelab hosts, networking,
router rules, Tailscale, monitoring, or self-hosted containers.

Declarative configuration and encrypted secrets live in the public GitOps
repository `~/homelab` (`wintermelons/homelab2`).

## 1. Read Before Acting (Avoid Rediscovery)

1. Read `~/homelab/topology.yaml` first to get the current public inventory of
   hosts, hardware, OS, containers, compose paths, reverse-proxy routes, router
   port forwards, and `secret_ref` pointers.
2. Check any host-local operational logs referenced in your workspace `AGENTS.md`
   before making changes.

## 2. Zero-Stdout Secret Access

All private IPs, domains, tailnet names, MAC addresses, credentials, and
denylisted privacy strings live encrypted in `~/homelab/secrets.sops.yaml`
(encrypted with SOPS + `age`; private key at `~/.config/sops/age/keys.txt`,
mode `600`, strictly outside the repo).

- **SSH via host aliases first**: Use `~/.ssh/config` host aliases (`chlorine`,
  `fluorine`, `titanium`, `caffeine`) so LAN IPs are rarely needed.
- **List keys without decrypting**:
  ```bash
  ~/homelab/scripts/secret keys
  ```
- **Non-credential network/host lookups**: Use `get-ns` (allowlisted strictly
  to `network`, `hosts`, and `hosts.<name>`):
  ```bash
  ~/homelab/scripts/secret get-ns network
  ~/homelab/scripts/secret get-ns hosts
  ~/homelab/scripts/secret get-ns hosts.boron
  ```
- **Authenticated commands without stdout leakage**: Use `exec` to inject
  decrypted secrets directly into the child process environment:
  ```bash
  ~/homelab/scripts/secret exec -e VAR=dot.path [...] -- <cmd ...>
  ```
- **Rotate or add secrets via stdin only** (never pass secret values in argv):
  ```bash
  printf '%s' "$NEW_VALUE" | ~/homelab/scripts/secret set <dot.path>
  ```
- **Strict prohibitions**:
  - **Never** print raw credentials, API keys, webhooks, or private keys to
    stdout, chat, or logs (for manual human editing, run `sops secrets.sops.yaml`).
  - **Never** store raw secrets in plaintext repository files, commit messages,
    or local operational logs.

## 3. Edit in Repo First (Declarative) vs. Out-of-Band (UI / Router)

- **Declarative configs** (Docker Compose stacks, env-native static configs,
  Prometheus/Alertmanager/Loki/Grafana/Alloy rules and configs, Recyclarr,
  Homepage, Frigate, Valheim, `deploy.yml`, `inventory.yml`, `scripts/`):
  - Always edit inside `~/homelab/` first — never edit only the live deployed
    copy and let Git drift.
  - Keep all configs **env-native** (no `.tmpl` config files or render scripts;
    only mode-`600` runtime `.env` / `/etc/alloy/alloy.env` files are rendered
    outside the repo by Ansible `deploy.yml` with `no_log: true`).
  - Keep all container images **pinned** to exact SemVer, commit, or digest tags
    (never `:latest` or `:stable`).
- **Out-of-band state** (TP-Link router LuCI port forwards / DHCP reservations,
  Nginx Proxy Manager UI proxy hosts, `*arr` / Jellyfin UI settings):
  - Apply the change live -> update `~/homelab/topology.yaml` and/or
    `~/homelab/secrets.sops.yaml` immediately -> commit and push.

## 4. Test, Diff, Deploy & Verify

1. **Run unit tests** whenever modifying anything under `~/homelab/scripts/`:
   ```bash
   cd ~/homelab && python3 -m unittest discover -s tests
   ```
2. **Check drift and deploy** using Ansible (`deploy.yml` + `community.sops`):
   ```bash
   cd ~/homelab
   ansible-playbook deploy.yml --limit <host> --check --diff
   ansible-playbook deploy.yml --limit <host>
   ```
   - Omit `--limit` for fleet-wide runs, or pass `--tags <svc>` (e.g.
     `monitoring`, `system`, `arr`, `valheim`, `nvr`) to narrow scope.
   - `deploy.yml` guards `fluorine` Valheim restarts if active players > 0
     unless `-e force=true` is passed.
   - For `caffeine`'s interactive-sudo system file (`/etc/modprobe.d/disable-uas.conf`),
     run `ansible-playbook deploy.yml --limit caffeine --tags caffeine-system -K`.
3. **Verify live health** before committing or closing out:
   ```bash
   cd ~/homelab && ansible-playbook deploy.yml --tags verify
   ```
   - Validates all Alloy configs, all 10 Docker Compose stacks, `promtool`,
     `amtool`, `24/24` Prometheus targets `UP`, only `Watchdog` active in
     Alertmanager, and live HTTP health of Homepage, Jellyfin, Valheim, and Frigate.
4. **Rollback if live verification fails**:
   - Uncommitted change:
     ```bash
     cd ~/homelab && git checkout -- <path> && ansible-playbook deploy.yml --limit <host>
     ```
   - Already-committed config change:
     ```bash
     cd ~/homelab && git revert <sha> && ansible-playbook deploy.yml --limit <host> && git push origin main
     ```
     *(Never blindly `git revert` a commit that rotated an external credential —
     revert only the config file hunks or rotate forward.)*

## 5. Leak-Check, Commit & Push

1. Stage and commit changes inside `~/homelab/`.
   - Tracked Git hooks run automatically — **never** bypass them with
     `--no-verify`: `.githooks/commit-msg` runs `scripts/check-leaks.py --file "$1"`,
     while `.githooks/pre-commit` and `.githooks/pre-push` run both
     `scripts/check-leaks.py` and `gitleaks`.
   - Commits are SSH-signed via `boron`'s dedicated automation signing key.
   - Append the Git trailer `Assisted-by: Antigravity` at the bottom of
     agent-driven commit messages (preceded by a blank line).
2. Push to GitHub:
   ```bash
   cd ~/homelab && git push origin main
   ```
   - Authenticates via `boron`'s repo-scoped deploy key under `Host github-homelab2`
     in `~/.ssh/config` (`git@github-homelab2:wintermelons/homelab2.git`).
