# Homelab GitOps Repository Rules

Declarative GitOps repository (`wintermelons/homelab2`) for a 5-host Linux homelab (`boron`, `chlorine`, `fluorine`, `caffeine`, `titanium`).

## Core Invariants

1. **Read `topology.yaml` first** to get the current public inventory of hosts, hardware, OS, pinned containers, compose paths, reverse-proxy routes, router port forwards, and `secret_ref` pointers.
2. **Zero-stdout secrets**: All credentials, API keys, webhooks, private IPs, domains, tailnet names, MACs, and privacy-denylisted strings live encrypted in `secrets.sops.yaml` (SOPS + `age`; private key outside Git at `~/.config/sops/age/keys.txt`).
   - Use `./scripts/secret` (`keys`, `exists`, `get-ns`, `exec`, stdin `set`) and prefer `~/.ssh/config` host aliases (`chlorine`, `fluorine`, `titanium`, `caffeine`).
   - **Never** print raw credentials/tokens to stdout, chat, or logs (`scripts/secret get` and `edit` are human-only), and **never** commit plaintext secrets or denylisted strings to repo files or commit messages.
3. **Edit in repo first (env-native)**: Never edit only live deployed copies and let Git drift. Keep all checked-in configs env-native (no `.tmpl` files or render scripts; only mode-`0600` runtime `.env` / `/etc/alloy/alloy.env` files are rendered outside the repo by `scripts/deploy.py`).
4. **Pin all container images**: Use exact SemVer, commit, or digest tags—never `:latest` or `:stable`.
5. **Test, validate, and deploy safely**:
   - Run `python3 -m unittest discover -s tests` after modifying anything under `scripts/`.
   - Use `./scripts/deploy.py --host <host> --check`, `--validate --strict`, and `--apply` (respecting the `fluorine` Valheim active-player guard).
   - Verify live service health before committing or closing out.
6. **Never bypass Git hooks**: Tracked `.githooks/` (`scripts/check-leaks.py` + `gitleaks`) must run on every commit and push—never pass `--no-verify`. Append the Git trailer `Assisted-by: Antigravity` (preceded by a blank line) to agent-driven commit messages.

## Full Operational Workflow

For the complete 5-step GitOps workflow—including `scripts/secret` recipes, out-of-band UI/router sync rules, `deploy.py` flags, live health checks, and rollback procedures—load and follow the `homelab-ops` skill (`.agents/skills/homelab-ops/SKILL.md` / `/homelab-ops`).
