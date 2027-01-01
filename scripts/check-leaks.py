#!/usr/bin/env python3
"""Simple, mechanical, fail-closed vault-aware leak scanner.

Audits secrets.sops.yaml (no comments/anchors/tags, all values ENC[AES256_GCM,...],
valid SOPS MAC), decrypts secrets in memory, and scans the repo (or --file) via
case-insensitive substring matching without ever echoing matched secret text.
"""

from __future__ import annotations

import argparse, os, re, subprocess, sys, urllib.parse
from pathlib import Path
from typing import Any

import yaml

DEFAULT_AGE_KEY = Path.home() / ".config" / "sops" / "age" / "keys.txt"
MAC_RE = re.compile(r"\A([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\Z")
CIPHERTEXT_RE = re.compile(
    r"ENC\[AES256_GCM,[^\]]+\]|-----BEGIN AGE ENCRYPTED FILE-----.*?-----END AGE ENCRYPTED FILE-----",
    re.DOTALL,
)
ALLOWED_SOPS_KEYS = frozenset({"age", "lastmodified", "mac", "unencrypted_suffix", "version", "kms", "gcp_kms", "azure_kv", "hc_vault", "pgp"})


class AuditError(Exception):
    """Raised on any fail-closed vault, key, or input integrity failure."""


def _check_encrypted(node: Any, path: str = "") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            _check_encrypted(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _check_encrypted(item, f"{path}[{i}]")
    elif not (isinstance(node, str) and node.startswith("ENC[AES256_GCM,") and node.endswith("]")):
        raise AuditError(f"unencrypted value at '{path}'")


def audit_and_decrypt(vault_path: Path) -> tuple[dict[str, Any], str]:
    if vault_path.is_symlink() or not vault_path.is_file():
        raise AuditError(f"vault missing or symlinked: {vault_path}")
    raw = vault_path.read_bytes()
    text = raw.decode("utf-8")
    for ln, line in enumerate(text.splitlines(), 1):
        if "#" in line:
            raise AuditError(f"{vault_path.name}:{ln}: YAML comments are forbidden in vault")
    for ev in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(ev, yaml.AliasEvent) or getattr(ev, "anchor", None) or getattr(ev, "tag", None):
            raise AuditError(f"{vault_path.name}: YAML anchors, aliases, and tags are forbidden")
    doc = yaml.safe_load(text)
    sops_meta = doc.get("sops") if isinstance(doc, dict) else None
    if not isinstance(sops_meta, dict) or not str(sops_meta.get("mac", "")).startswith("ENC[AES256_GCM,"):
        raise AuditError(f"{vault_path.name}: missing sops metadata or encrypted mac")
    if not set(sops_meta) <= ALLOWED_SOPS_KEYS or not isinstance(sops_meta.get("age"), list):
        raise AuditError(f"{vault_path.name}: unexpected sops metadata keys")
    if any(not isinstance(a, dict) or not set(a) <= {"recipient", "enc"} for a in sops_meta["age"]):
        raise AuditError(f"{vault_path.name}: unexpected keys in sops.age")
    data_keys = [k for k in doc if k != "sops"]
    if not data_keys:
        raise AuditError(f"{vault_path.name}: vault has no encrypted keys outside 'sops'")
    for k in data_keys:
        _check_encrypted(doc[k], str(k))

    env = {**os.environ, "SOPS_DISABLE_VERSION_CHECK": "true"}
    env.pop("SOPS_CONFIG", None)
    env.setdefault("SOPS_AGE_KEY_FILE", str(DEFAULT_AGE_KEY))
    if not env.get("SOPS_AGE_KEY") and not Path(env["SOPS_AGE_KEY_FILE"]).is_file():
        raise AuditError("SOPS age key file not found (set SOPS_AGE_KEY_FILE)")
    proc = subprocess.run(
        ["sops", "--decrypt", "--input-type", "yaml", "--output-type", "yaml", "/dev/stdin"],
        input=raw, capture_output=True, env=env, check=False,
    )
    if proc.returncode != 0:
        raise AuditError(f"sops decrypt/MAC check failed (exit {proc.returncode})")
    data = yaml.safe_load(proc.stdout.decode("utf-8"))
    if not isinstance(data, dict):
        raise AuditError("decrypted vault is not a YAML mapping")
    return data, CIPHERTEXT_RE.sub("", text)


def collect_needles(data: Any, prefix: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            if prefix or k != "sops":
                out.extend(collect_needles(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            out.extend(collect_needles(item, f"{prefix}[{i}]"))
    elif data is not None and not isinstance(data, bool):
        val = str(data).strip()
        if not val:
            return out
        low = val.lower()
        out.append((prefix, low))
        if MAC_RE.fullmatch(low):
            out.append((f"{prefix} (alt-mac)", low.replace(":", "-") if ":" in low else low.replace("-", ":")))
    return out


def scan_text(text: str, location: str, needles: list[tuple[str, str]]) -> list[str]:
    findings: list[str] = []
    loc_matched = [k for k, n in needles if n in location.lower()]
    safe_loc = "<REDACTED_PATH>" if loc_matched else location
    findings.extend(f"{safe_loc}:0: matched vault key {k} (filename)" for k in loc_matched)
    for ln, line in enumerate(text.splitlines(), 1):
        haystacks = [line.lower()]
        if "%" in line:
            haystacks.append(urllib.parse.unquote(line).lower())
        for key, needle in needles:
            if any(needle in h for h in haystacks):
                findings.append(f"{safe_loc}:{ln}: matched vault key {key}")
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed mechanical vault leak scanner.")
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--vault", type=Path, default=None)
    ap.add_argument("--file", type=Path, default=None, help="Scan a single file (e.g. commit-msg).")
    ap.add_argument("--all", action="store_true", help="No-op alias (default scans whole repo).")
    args = ap.parse_args(argv)
    repo = args.repo.resolve()
    vault_raw = args.vault if args.vault else (repo / "secrets.sops.yaml")

    try:
        if vault_raw.is_symlink():
            raise AuditError(f"vault must not be a symlink: {vault_raw}")
        vault = vault_raw.resolve()
        decrypted, vault_plaintext = audit_and_decrypt(vault)
        needles = collect_needles(decrypted)
        findings: list[str] = []
        if args.file is not None:
            if not args.file.is_file():
                raise AuditError(f"file not found: {args.file}")
            findings = scan_text(args.file.read_text("utf-8", errors="replace"), args.file.name, needles)
        else:
            vault_rel = vault.relative_to(repo).as_posix() if vault.is_relative_to(repo) else "secrets.sops.yaml"
            findings.extend(scan_text(vault_plaintext, vault_rel, needles))
            ls = subprocess.run(
                ["git", "-C", str(repo), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                capture_output=True, check=True,
            )
            for raw_rel in ls.stdout.split(b"\x00"):
                rel = raw_rel.decode("utf-8", errors="replace")
                if not rel or rel == vault_rel:
                    continue
                full = repo / rel
                body = os.readlink(full) if full.is_symlink() else (full.read_bytes().decode("utf-8", errors="replace") if full.is_file() else None)
                if body is not None:
                    findings.extend(scan_text(body, rel, needles))
    except AuditError as exc:
        print(f"[check-leaks] FAIL-CLOSED ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeDecodeError, RecursionError, yaml.YAMLError, subprocess.CalledProcessError) as exc:
        print(f"[check-leaks] FAIL-CLOSED ERROR: {type(exc).__name__}", file=sys.stderr)
        return 2

    if findings:
        print(f"[check-leaks] BLOCKED: {len(findings)} leak(s) found:\n" + "\n".join(f"  - {f}" for f in findings), file=sys.stderr)
        return 1
    print("[check-leaks] OK: vault integrity verified and 0 leaks found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
