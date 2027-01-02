# homelab

Declarative GitOps repository for a multi-host Linux homelab, combining **public, env-native configurations** with a **SOPS + `age` encrypted secret vault** and automated leak-prevention guardrails.

[`topology.yaml`](topology.yaml) is the single source of truth for the public fleet inventory (hosts, OS versions, hardware specs, pinned containers, router/ingress rules, Tailscale Serve routes, tooling, and `secret_ref` pointers). All private values—credentials, API keys, webhooks, domains, Tailscale tailnet names, LAN/Tailscale IPs, and MAC addresses—live encrypted in [`secrets.sops.yaml`](secrets.sops.yaml).

---

## Architecture Highlights

- **Env-Native Static Configs (Zero Config Templates):** Every checked-in config file is the real, directly runnable config—no `.tmpl` files or config-rendering scripts. Runtime secrets are injected solely via mode-`0600` `.env` files (and `/etc/alloy/alloy.env`) rendered **outside** the repository, paired with per-service Compose `environment:` allowlists, `extra_hosts:`, `secrets: { environment: ... }`, `configs: { content: ... }`, and native `!env_var` / `webhook_url_file` support.
- **SOPS + `age` Encrypted Vault:** [`secrets.sops.yaml`](secrets.sops.yaml) stores plaintext neutral keys with AES-256-GCM encrypted values wrapped by a single `age` public recipient in [`.sops.yaml`](.sops.yaml). The `age` private key stays strictly outside the repository (see [`topology.yaml`](topology.yaml) for local tooling and key path details).
- **Zero-Stdout Secret CLI ([`scripts/secret`](scripts/secret)):** Agent-safe wrapper over SOPS supporting `keys`, `exists`, allowlisted non-credential `get-ns`, in-memory `exec --env ... -- <cmd>` injection, and stdin-driven `set` so raw credentials never enter stdout, shell history, or process `argv`.
- **Multi-Layer Leak Prevention ([`scripts/check-leaks.py`](scripts/check-leaks.py) + `gitleaks` + [`.githooks/`](.githooks)):** Tracked `commit-msg`, `pre-commit`, and `pre-push` hooks combine a fail-closed, vault-aware mechanical scanner (auditing SOPS MAC integrity and scanning 100% of tracked/non-ignored files and commit messages against every vaulted value and encrypted denylist) with `gitleaks` for generic token detection across staged diffs and push ranges.
- **Tmpfs-Validated Deploy Pipeline ([`scripts/deploy.py`](scripts/deploy.py) & [`deploy-manifest.yaml`](deploy-manifest.yaml)):** Stages configs and rendered `.env` files in verified RAM-backed `tmpfs` (`umask 077`, exclusive `flock`), validates with `docker compose config --quiet`, PyYAML (`!env_var`), `alloy validate`, `promtool`, and `amtool`, then performs explicit per-file sync (protecting co-located stateful data) with a per-file reload/recreate matrix and service safety guards.
- **Pinned Container Images:** Every container image across the fleet is pinned to an exact SemVer tag, commit SHA, or immutable digest (never `:latest` or `:stable`) for deterministic rollbacks via `git revert`.

---

## Repository Layout

```text
.
├── .agents/                # Agent skills (homelab-ops workflow)
├── .githooks/              # Tracked commit-msg, pre-commit, and pre-push leak-prevention hooks
├── .sops.yaml              # SOPS encryption rules (public age recipient only)
├── AGENTS.md               # Repository-level GitOps invariants for coding agents
├── common/                 # Shared Docker Compose defaults, Alloy configs, and systemd units
├── deploy-manifest.yaml    # Declarative file sync, .env specs, ownership/modes, and reload matrix
├── docs/                   # Public architecture HLDs
├── hosts/                  # Per-host Compose stacks, configs, and host notes (see topology.yaml)
├── scripts/                # secret, check-leaks.py, deploy.py
├── secrets.sops.yaml       # SOPS + age encrypted key-value vault
├── tests/                  # Unit tests for secret, check-leaks.py, and deploy.py
└── topology.yaml           # Source of truth for public fleet inventory & metadata
```

---

## Quick-Start Commands

Enable the tracked Git hooks once after cloning:

```bash
git config core.hooksPath .githooks
```

### Secrets (`scripts/secret`)

```bash
./scripts/secret keys                                       # List all vault key paths (no decryption)
./scripts/secret exists <dot.path>                          # Exit 0/1 without printing value
./scripts/secret get-ns network                             # JSON lookup for allowlisted non-credential namespaces
./scripts/secret exec --env VAR=<dot.path> -- <cmd>         # Inject secret into child env (zero stdout)
./scripts/secret set <dot.path>                             # Update value from stdin (in-memory re-encryption)
./scripts/secret edit                                       # Interactive SOPS editor for humans
```

### Leak Scanning & Unit Tests

```bash
./scripts/check-leaks.py                                    # Vault-aware leak scan + fail-closed SOPS MAC audit
gitleaks git --redact --no-banner                           # Full Git history generic secret scan
gitleaks dir --redact --no-banner                           # Working tree generic secret scan
python3 -m unittest discover -s tests -v                    # Run all script & hook unit tests
```

### Deploy Pipeline (`scripts/deploy.py`)

```bash
./scripts/deploy.py --host all --check                            # Read-only redacted content drift check
./scripts/deploy.py --host <host> --service <service> --validate  # Stage in tmpfs & run all validators (no writes)
./scripts/deploy.py --host <host> --service <service> --apply     # Lock -> validate -> atomic sync -> targeted reload
```

---

## Documentation

- [**`topology.yaml`**](topology.yaml) — Single source of truth for the public fleet inventory (hosts, OS, hardware, pinned containers, ports, router/ingress/Tailscale Serve config, tooling, and `secret_ref` mappings).
- [**`docs/gitops-hld.md`**](docs/gitops-hld.md) — GitOps, SOPS + `age` vault, env-native architecture, leak prevention, deploy pipeline, and disaster recovery runbooks.
- [**`docs/monitoring-hld.md`**](docs/monitoring-hld.md) — Centralized monitoring, logging, alerting, and dead-man's switch architecture.
