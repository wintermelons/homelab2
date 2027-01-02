# homelab

Declarative GitOps repository for a multi-host Linux homelab, combining **public, env-native configurations**, a **SOPS + `age` encrypted secret vault**, **Ansible** deployment, and automated leak-prevention guardrails.

[`topology.yaml`](topology.yaml) is the single source of truth for the public fleet inventory (hosts, OS versions, hardware specs, pinned containers, router/ingress rules, Tailscale Serve routes, tooling, and `secret_ref` pointers). All private values—credentials, API keys, webhooks, domains, Tailscale tailnet names, LAN/Tailscale IPs, and MAC addresses—live encrypted in [`secrets.sops.yaml`](secrets.sops.yaml).

---

## Architecture Highlights

- **Env-Native Static Configs (Zero Config Templates):** Every checked-in config file is the real, directly runnable config—no `.tmpl` files or config-rendering scripts. Runtime secrets are injected solely via mode-`0600` `.env` files (and `/etc/alloy/alloy.env`) rendered **outside** the repository by Ansible (`no_log: true`), paired with per-service Compose `environment:` allowlists, `extra_hosts:`, `secrets: { environment: ... }`, `configs: { content: ... }`, and native `!env_var` / `webhook_url_file` support.
- **SOPS + `age` Encrypted Vault:** [`secrets.sops.yaml`](secrets.sops.yaml) stores plaintext neutral keys with AES-256-GCM encrypted values wrapped by a single `age` public recipient in [`.sops.yaml`](.sops.yaml). The `age` private key stays strictly outside the repository (see [`topology.yaml`](topology.yaml) for local tooling and key path details).
- **Minimal Zero-Stdout Secret CLI ([`scripts/secret`](scripts/secret)):** Lightweight wrapper over SOPS supporting `keys`, allowlisted non-credential `get-ns`, in-memory `exec -e ... -- <cmd>` injection, and stdin-driven `set` so raw credentials never enter stdout, shell history, or process `argv`.
- **Ansible + `community.sops` Deployment ([`deploy.yml`](deploy.yml) & [`inventory.yml`](inventory.yml)):** Standard Ansible playbook decrypting `secrets.sops.yaml` in memory via `community.sops.load_vars`, supporting `--check --diff` drift detection, targeted per-service handlers (including live `promtool`/`amtool`/`alloy validate` checks), explicit per-file sync (protecting co-located stateful data), and the `fluorine` Valheim active-player guard.
- **Multi-Layer Leak Prevention ([`scripts/check-leaks.py`](scripts/check-leaks.py) + `gitleaks` + [`.githooks/`](.githooks)):** Tracked `commit-msg`, `pre-commit`, and `pre-push` hooks combine a fail-closed, vault-aware mechanical scanner (auditing SOPS MAC integrity and scanning 100% of tracked/non-ignored files and commit messages against every vaulted value and encrypted denylist) with `gitleaks` for generic token detection across staged diffs and push ranges.
- **Pinned Container Images:** Every container image across the fleet is pinned to an exact SemVer tag, commit SHA, or immutable digest (never `:latest` or `:stable`) for deterministic rollbacks via `git revert`.

---

## Repository Layout

```text
.
├── .agents/                # Agent skills (homelab-ops workflow)
├── .githooks/              # Tracked commit-msg, pre-commit, and pre-push leak-prevention hooks
├── .sops.yaml              # SOPS encryption rules (public age recipient only)
├── AGENTS.md               # Repository-level GitOps invariants for coding agents
├── ansible.cfg             # Ansible defaults & SSH pipelining config
├── common/                 # Shared Docker Compose defaults, Alloy configs, and systemd units
├── deploy.yml              # Ansible fleet deployment playbook (SOPS + targeted handlers + --tags verify)
├── docs/                   # Public architecture HLDs
├── e2e-drill.yml           # Opt-in downtime drill: backup & regenerate all env files + cold-relaunch & verify
├── hosts/                  # Per-host Compose stacks, configs, and host notes (see topology.yaml)
├── inventory.yml           # Ansible fleet inventory (uses ~/.ssh/config host aliases; zero IPs)
├── scripts/                # secret (minimal SOPS wrapper), check-leaks.py
├── secrets.sops.yaml       # SOPS + age encrypted key-value vault
├── tests/                  # Unit tests for secret and check-leaks.py
└── topology.yaml           # Source of truth for public fleet inventory & metadata
```

---

## Quick-Start Commands

Enable the tracked Git hooks once after cloning:

```bash
git config core.hooksPath .githooks
```

### Secrets (`scripts/secret` & `sops`)

```bash
./scripts/secret keys                                       # List all vault key paths (no decryption)
./scripts/secret get-ns network                             # JSON lookup for allowlisted non-credential namespaces
./scripts/secret exec -e VAR=<dot.path> -- <cmd>            # Inject secret into child env (zero stdout)
./scripts/secret set <dot.path>                             # Update value from stdin (in-memory re-encryption)
sops secrets.sops.yaml                                      # Interactive SOPS editor for humans
```

### Deploy (`deploy.yml`)

```bash
ansible-playbook deploy.yml --check --diff                  # Fleet-wide read-only drift check
ansible-playbook deploy.yml --limit boron --tags monitoring # Apply a single host/service
ansible-playbook deploy.yml --tags verify                   # Validate configs + live fleet health
ansible-playbook e2e-drill.yml -e confirm_downtime=true     # Full env backup/regenerate + cold-relaunch E2E drill (brief downtime)
ansible-playbook deploy.yml --limit fluorine -e force=true  # Override Valheim active-player guard
ansible-playbook deploy.yml --limit caffeine --tags caffeine-system -K  # Interactive sudo target
```

### Leak Scanning & Unit Tests

```bash
./scripts/check-leaks.py                                    # Vault-aware leak scan + fail-closed SOPS MAC audit
gitleaks git --redact --no-banner                           # Full Git history generic secret scan
gitleaks dir --redact --no-banner                           # Working tree generic secret scan
python3 -m unittest discover -s tests -v                    # Run script & hook unit tests
```

---

## Documentation

- [**`topology.yaml`**](topology.yaml) — Single source of truth for the public fleet inventory (hosts, OS, hardware, pinned containers, ports, router/ingress/Tailscale Serve config, tooling, and `secret_ref` mappings).
- [**`docs/gitops-hld.md`**](docs/gitops-hld.md) — GitOps, SOPS + `age` vault, env-native architecture, leak prevention, deployment, and disaster recovery runbooks.
- [**`docs/monitoring-hld.md`**](docs/monitoring-hld.md) — Centralized monitoring, logging, alerting, and dead-man's switch architecture.
