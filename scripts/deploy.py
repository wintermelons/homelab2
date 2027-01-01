#!/usr/bin/env python3
"""Declarative GitOps deploy pipeline for the homelab fleet.

Reads deploy-manifest.yaml, decrypts secrets.sops.yaml in memory via SOPS+age,
stages rendered .env / alloy.env files strictly inside a verified RAM-backed
tmpfs directory (umask 077, exclusive flock), and supports three explicit modes:

  --check / --dry-run : Read-only redacted content diff (exits 2 on drift, 0 clean)
  --validate          : Tmpfs staging + compose/YAML/JSON/alloy/promtool/amtool checks
  --apply             : Lock -> strict validate -> atomic sync -> targeted reload matrix
"""

from __future__ import annotations

import argparse
import base64
import difflib
import fcntl
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

# Pure config leaf directories explicitly permitted to use rsync --delete.
# Anchored to ~/monitoring/...; stateful directories (bepinex, nginx, recyclarr,
# nvr, homepage/config, etc.) are NEVER allowed.
ALLOWED_DELETE_LEAF_DESTS: frozenset[str] = frozenset(
    {
        "~/monitoring/prometheus/rules",
        "~/monitoring/loki/rules/fake",
        "~/monitoring/grafana/provisioning/dashboards/json",
    }
)

FORBIDDEN_DELETE_SEGMENTS: tuple[str, ...] = (
    "bepinex",
    "nginx",
    "recyclarr",
    "nvr",
    "homepage",
    "valheim",
    "letsencrypt",
    "data",
)

ENV_DIFF_LINE_RE = re.compile(r"^([ +-])([A-Za-z_][A-Za-z0-9_]*=)(.*?)(\r?\n?)$")

VALID_ACTIONS: frozenset[str] = frozenset(
    {
        "none",
        "compose_up",
        "http_reload",
        "compose_restart",
        "systemd_reload",
        "daemon_reload_and_restart",
        "sysctl",
        "manual_reboot_required",
    }
)

VAULT_REF_RE = re.compile(r"\$\{([A-Za-z0-9_]+(?:\.[A-Za-z0-9_-]+)*)\}")
OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
SAFE_DOTENV_VALUE_RE = re.compile(r"^[A-Za-z0-9_./:@,+-]*$")


class DeployError(Exception):
    """Base error for deploy pipeline failures."""


class SecurityError(DeployError):
    """Fail-closed security check violation."""


class VaultKeyError(DeployError):
    """Missing or invalid key path in decrypted vault."""


class ValidationError(DeployError):
    """Manifest or configuration validation failure."""


class ActivePlayerGuardError(DeployError):
    """Aborted deploy because active players are online."""


class HomelabSafeLoader(yaml.SafeLoader):
    """PyYAML SafeLoader subclass supporting Recyclarr's !env_var tag safely."""


def _construct_env_var(loader: yaml.SafeLoader, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return f"!env_var:{loader.construct_scalar(node)}"
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return None


HomelabSafeLoader.add_constructor("!env_var", _construct_env_var)


def load_yaml_safe(text: str) -> Any:
    """Parse YAML safely with !env_var support while blocking unsafe YAML tags."""
    return yaml.load(text, Loader=HomelabSafeLoader)


def _unescape_mountinfo_field(field_str: str) -> str:
    return OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), field_str)


def verify_tmpfs_mount(
    target_dir: str | Path,
    mountinfo_path: str | Path = "/proc/self/mountinfo",
    require_uid: int | None = None,
) -> Path:
    """Verify target_dir exists and resides on a real tmpfs mount via mountinfo.

    Fails closed (raises SecurityError) if target_dir does not exist, is not
    owned by require_uid (when specified), or is not backed by tmpfs.
    NEVER falls back to /tmp or disk-backed storage.
    """
    path = Path(target_dir)
    if not path.exists() or not path.is_dir():
        raise SecurityError(f"Staging root does not exist or is not a directory: {path}")

    real_path = Path(os.path.realpath(path))
    st = real_path.stat()
    if require_uid is not None and st.st_uid != require_uid:
        raise SecurityError(
            f"Staging root {real_path} is not owned by current UID {require_uid}"
        )

    try:
        mountinfo_text = Path(mountinfo_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise SecurityError(f"Cannot read mountinfo at {mountinfo_path}: {exc}") from exc

    best_mp: str | None = None
    best_fstype: str | None = None
    real_str = str(real_path)

    for raw_line in mountinfo_text.splitlines():
        line = raw_line.strip()
        if not line or " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or not right_fields:
            continue
        mount_point = _unescape_mountinfo_field(left_fields[4])
        fs_type = right_fields[0]

        if mount_point == "/":
            matches = real_str.startswith("/")
        else:
            matches = real_str == mount_point or real_str.startswith(mount_point + "/")

        if matches and (best_mp is None or len(mount_point) >= len(best_mp)):
            best_mp = mount_point
            best_fstype = fs_type

    if best_mp is None or best_fstype != "tmpfs":
        raise SecurityError(
            f"Refusing to stage on non-tmpfs path {real_path} "
            f"(resolved mount={best_mp!r}, fstype={best_fstype!r}); "
            "a real RAM-backed tmpfs mount is required."
        )

    return real_path


def default_runtime_dir() -> Path:
    """Return /run/user/<uid> (never falling back to /tmp)."""
    return Path(f"/run/user/{os.getuid()}")


class DeployLock:
    """Exclusive non-blocking flock under /run/user/$UID/homelab-deploy.lock."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fd: int | None = None

    def acquire(self) -> None:
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise DeployError(
                f"Another deploy is already holding lock {self.lock_path}"
            ) from exc
        except Exception:
            os.close(fd)
            raise
        self._fd = fd

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> "DeployLock":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


class TmpfsStaging:
    """Context manager creating a 0700 tmpfs staging directory with signal cleanup."""

    def __init__(
        self,
        runtime_dir: Path | None = None,
        mountinfo_path: str | Path = "/proc/self/mountinfo",
        prefix: str = "homelab-deploy-",
        install_signal_handlers: bool = True,
    ) -> None:
        self.runtime_dir = runtime_dir or default_runtime_dir()
        self.mountinfo_path = mountinfo_path
        self.prefix = prefix
        self.install_signal_handlers = install_signal_handlers
        self.path: Path | None = None
        self._prev_sigint: Any = None
        self._prev_sigterm: Any = None
        self._prev_sighup: Any = None

    def _cleanup(self) -> None:
        if self.path is not None and self.path.exists():
            shutil.rmtree(self.path, ignore_errors=True)

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        self._cleanup()
        raise SystemExit(128 + signum)

    def __enter__(self) -> Path:
        os.umask(0o077)
        require_uid = os.getuid() if self.runtime_dir == default_runtime_dir() else None
        verified_root = verify_tmpfs_mount(
            self.runtime_dir,
            mountinfo_path=self.mountinfo_path,
            require_uid=require_uid,
        )
        created = Path(tempfile.mkdtemp(dir=str(verified_root), prefix=self.prefix))
        os.chmod(created, 0o700)
        self.path = created

        if self.install_signal_handlers:
            self._prev_sigint = signal.getsignal(signal.SIGINT)
            self._prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGINT, self._handle_signal)
            signal.signal(signal.SIGTERM, self._handle_signal)
            if hasattr(signal, "SIGHUP"):
                self._prev_sighup = signal.getsignal(signal.SIGHUP)
                signal.signal(signal.SIGHUP, self._handle_signal)
        return created

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            self._cleanup()
        finally:
            if self.install_signal_handlers:
                if self._prev_sigint is not None:
                    signal.signal(signal.SIGINT, self._prev_sigint)
                if self._prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, self._prev_sigterm)
                if self._prev_sighup is not None and hasattr(signal, "SIGHUP"):
                    signal.signal(signal.SIGHUP, self._prev_sighup)


def default_age_key_file() -> Path:
    env_val = os.environ.get("SOPS_AGE_KEY_FILE")
    if env_val:
        return Path(env_val)
    return Path.home() / ".config" / "sops" / "age" / "keys.txt"


def decrypt_vault_in_memory(
    vault_path: Path,
    age_key_file: Path | None = None,
) -> dict[str, Any]:
    """Decrypt secrets.sops.yaml strictly in memory using SOPS + age."""
    if not vault_path.is_file():
        raise DeployError(f"Vault file not found: {vault_path}")

    key_file = age_key_file or default_age_key_file()
    if not key_file.is_file():
        raise SecurityError(f"age private key file not found: {key_file}")

    env = os.environ.copy()
    env["SOPS_AGE_KEY_FILE"] = str(key_file)
    env["SOPS_DISABLE_VERSION_CHECK"] = "true"

    try:
        proc = subprocess.run(
            ["sops", "-d", str(vault_path)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
    except OSError as exc:
        raise DeployError(f"Failed to execute 'sops' binary: {exc}") from exc
    if proc.returncode != 0:
        raise SecurityError(
            f"Failed to decrypt vault {vault_path} (sops exit {proc.returncode})"
        )

    try:
        data = yaml.safe_load(proc.stdout)
    except yaml.YAMLError as exc:
        raise SecurityError(
            f"Decrypted vault {vault_path} is not valid YAML"
        ) from exc
    if not isinstance(data, dict):
        raise SecurityError(f"Decrypted vault {vault_path} did not parse to a mapping")
    return data


def lookup_vault_path(vault: dict[str, Any], dot_path: str) -> Any:
    """Resolve a dot-separated key path in the decrypted vault."""
    cur: Any = vault
    for part in dot_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise VaultKeyError(f"Missing vault key path: {dot_path}")
        cur = cur[part]
    if cur is None or (isinstance(cur, str) and cur == ""):
        raise VaultKeyError(f"Empty vault value at key path: {dot_path}")
    return cur


def extract_vault_refs(text: str) -> list[str]:
    """Return all ${dot.path} references found in a template string."""
    return VAULT_REF_RE.findall(text)


def interpolate_vault_string(template: str, vault: dict[str, Any]) -> str:
    """Substitute ${dot.path} references in memory from the decrypted vault."""

    def _replace(match: re.Match[str]) -> str:
        key_path = match.group(1)
        val = lookup_vault_path(vault, key_path)
        if isinstance(val, (dict, list)):
            raise VaultKeyError(
                f"Vault key path {key_path} resolved to non-scalar value"
            )
        return str(val)

    return VAULT_REF_RE.sub(_replace, template)


def _flatten_vault_leaves(
    obj: Any, prefix: str = ""
) -> list[tuple[str, str]]:
    leaves: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not prefix and k == "sops":
                continue
            child = f"{prefix}.{k}" if prefix else str(k)
            leaves.extend(_flatten_vault_leaves(v, child))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            leaves.extend(_flatten_vault_leaves(item, f"{prefix}[{idx}]"))
    elif obj is not None and not isinstance(obj, bool):
        s = str(obj)
        if s:
            leaves.append((prefix, s))
    return leaves


class SecretRedactor:
    """Masks all vault secrets and common encoded variants as ***REDACTED***."""

    MARKER = "***REDACTED***"

    def __init__(self, vault: dict[str, Any]) -> None:
        exact_tokens: set[str] = set()
        ci_tokens: set[str] = set()

        leaves = _flatten_vault_leaves(vault)
        leaf_map = dict(leaves)

        for key_path, val in leaves:
            exact_tokens.add(val)

            # Case-insensitive matching for domains, IPs, MACs, usernames, denylist.
            if (
                key_path.startswith(("network.", "hosts.", "leak_check."))
                or key_path.endswith(("_user", "_username", "_domain", "_mac", "mac"))
            ):
                if len(val) >= 3:
                    ci_tokens.add(val)

            # MAC alternate separator (- vs :)
            if re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", val):
                ci_tokens.add(val.replace(":", "-"))
                ci_tokens.add(val)

            if len(val) >= 4:
                q1 = urllib.parse.quote(val, safe="")
                q2 = urllib.parse.quote_plus(val)
                if q1 != val:
                    exact_tokens.add(q1)
                if q2 != val:
                    exact_tokens.add(q2)
                b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
                exact_tokens.add(b64)

            # Webhook / URL secret path segments
            if val.startswith(("http://", "https://")):
                parsed = urllib.parse.urlparse(val)
                segments = [seg for seg in parsed.path.split("/") if len(seg) >= 12]
                for seg in segments:
                    exact_tokens.add(seg)

        # Paired user:pass base64 variants
        pair_suffixes = (
            ("_user", "_pass"),
            ("_user", "_password"),
            ("_username", "_password"),
            ("_admin_user", "_admin_password"),
            ("_rtsp_user", "_pass"),
            ("_onvif_user", "_pass"),
        )
        for key_path, user_val in leaves:
            for u_suf, p_suf in pair_suffixes:
                if key_path.endswith(u_suf):
                    pass_key = key_path[: -len(u_suf)] + p_suf
                    if pass_key in leaf_map:
                        combo = f"{user_val}:{leaf_map[pass_key]}"
                        exact_tokens.add(
                            base64.b64encode(combo.encode("utf-8")).decode("ascii")
                        )

        self._exact_sorted = sorted(
            (t for t in exact_tokens if len(t) >= 3), key=len, reverse=True
        )
        self._ci_patterns = [
            re.compile(re.escape(t), re.IGNORECASE)
            for t in sorted((t for t in ci_tokens if len(t) >= 3), key=len, reverse=True)
        ]

    def redact(self, text: str) -> str:
        out = text
        for tok in self._exact_sorted:
            if tok in out:
                out = out.replace(tok, self.MARKER)
        for pat in self._ci_patterns:
            out = pat.sub(self.MARKER, out)
        return out


def format_dotenv_line(key: str, value: str, env_format: str = "dotenv") -> str:
    """Format a KEY=VALUE line safely for Compose .env or systemd EnvironmentFile."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        raise ValidationError(f"Invalid environment variable name: {key!r}")
    if "\n" in value or "\r" in value:
        raise ValidationError(f"Newline not allowed in env value for {key}")

    if SAFE_DOTENV_VALUE_RE.fullmatch(value):
        return f"{key}={value}"

    if env_format == "systemd":
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'{key}="{escaped}"'

    # Compose .env: single-quoting preserves literal $, #, spaces, etc.
    if "'" not in value:
        return f"{key}='{value}'"
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
    )
    return f'{key}="{escaped}"'


def render_env_content(
    vars_spec: dict[str, str],
    vault: dict[str, Any],
    env_format: str = "dotenv",
) -> str:
    """Render an entire .env or alloy.env file in memory."""
    lines: list[str] = []
    for key, raw_val in vars_spec.items():
        resolved = interpolate_vault_string(str(raw_val), vault)
        lines.append(format_dotenv_line(key, resolved, env_format=env_format))
    return "\n".join(lines) + "\n"


def write_secret_file(path: Path, content: str, mode: int = 0o600) -> None:
    """Write a sensitive file with strict permissions (default 0600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    fh: Any = None
    try:
        os.fchmod(fd, mode)
        fh = os.fdopen(fd, "w", encoding="utf-8")
        fh.write(content)
    except Exception:
        if fh is None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    finally:
        if fh is not None:
            fh.close()


def _ensure_local_dir_0755(path: Path) -> None:
    """Create missing local non-secret directories with explicit 0755 permissions.

    Because deploy.py runs under os.umask(0o077), plain mkdir() creates 0700
    directories that break non-UID-1000 containers (Prometheus/Loki/Grafana).
    Only newly created directories are chmodded to 0755.
    """
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    if not missing:
        return
    path.mkdir(parents=True, exist_ok=True)
    for created_dir in reversed(missing):
        os.chmod(created_dir, 0o755)


def validate_delete_dir_allowed(dest: str) -> None:
    """Fail closed if a sync_dir with delete=true targets any non-allowlisted path."""
    raw_parts = [p for p in dest.split("/") if p]
    if ".." in raw_parts:
        raise SecurityError(
            f"Refusing delete=true on path containing parent traversal ('..'): {dest}"
        )
    normalized = posixpath.normpath(dest.rstrip("/"))
    parts = [p for p in normalized.split("/") if p and p != "~"]
    for bad in FORBIDDEN_DELETE_SEGMENTS:
        if bad in parts:
            raise SecurityError(
                f"Refusing delete=true on protected/stateful path: {dest}"
            )
    if normalized not in ALLOWED_DELETE_LEAF_DESTS:
        raise SecurityError(
            f"Refusing delete=true on non-allowlisted directory: {dest} "
            f"(allowed leaf targets: {', '.join(sorted(ALLOWED_DELETE_LEAF_DESTS))})"
        )


def _normalize_on_change(raw: Any, context: str) -> dict[str, Any]:
    if raw is None or raw == "none":
        return {"action": "none"}
    if isinstance(raw, str):
        if raw not in VALID_ACTIONS:
            raise ValidationError(f"Unknown on_change action {raw!r} in {context}")
        return {"action": raw}
    if isinstance(raw, dict):
        action = raw.get("action")
        if action not in VALID_ACTIONS:
            raise ValidationError(f"Unknown on_change action {action!r} in {context}")
        return dict(raw)
    raise ValidationError(f"Invalid on_change spec in {context}: {raw!r}")


def validate_manifest_schema(manifest: dict[str, Any]) -> None:
    """Validate deploy-manifest.yaml structure, actions, dependencies, and safety."""
    if not isinstance(manifest, dict):
        raise ValidationError("Manifest root must be a YAML mapping")
    if manifest.get("version") != 1:
        raise ValidationError(f"Unsupported manifest version: {manifest.get('version')!r}")

    hosts = manifest.get("hosts")
    if not isinstance(hosts, dict) or not hosts:
        raise ValidationError("Manifest must define a non-empty 'hosts' mapping")

    for host_name, host_cfg in hosts.items():
        if not isinstance(host_cfg, dict):
            raise ValidationError(f"Host {host_name!r} must be a mapping")
        transport = host_cfg.get("transport", "ssh")
        if transport not in ("local", "ssh"):
            raise ValidationError(
                f"Host {host_name!r} has invalid transport {transport!r}"
            )
        services = host_cfg.get("services")
        if not isinstance(services, dict) or not services:
            raise ValidationError(f"Host {host_name!r} must define non-empty 'services'")

        # Verify dependency ordering is acyclic and references valid services.
        resolve_service_order(host_name, services)

        for svc_name, svc_cfg in services.items():
            ctx = f"{host_name}.{svc_name}"
            if not isinstance(svc_cfg, dict):
                raise ValidationError(f"Service {ctx} must be a mapping")
            svc_type = svc_cfg.get("type")
            if svc_type not in ("compose", "system", "files"):
                raise ValidationError(f"Service {ctx} has invalid type {svc_type!r}")
            if svc_type == "compose":
                if not svc_cfg.get("compose_dir") or not svc_cfg.get("compose_file"):
                    raise ValidationError(
                        f"Compose service {ctx} requires 'compose_dir' and 'compose_file'"
                    )

            for idx, env_entry in enumerate(svc_cfg.get("env_files", [])):
                ectx = f"{ctx}.env_files[{idx}]"
                for req in ("dest", "owner", "mode", "sudo", "vars", "on_change"):
                    if req not in env_entry:
                        raise ValidationError(f"Missing required field {req!r} in {ectx}")
                if not isinstance(env_entry["vars"], dict):
                    raise ValidationError(f"'vars' must be a mapping in {ectx}")
                _normalize_on_change(env_entry["on_change"], ectx)

            for idx, f_entry in enumerate(svc_cfg.get("files", [])):
                fctx = f"{ctx}.files[{idx}]"
                for req in ("src", "dest", "owner", "mode", "sudo", "on_change"):
                    if req not in f_entry:
                        raise ValidationError(f"Missing required field {req!r} in {fctx}")
                _normalize_on_change(f_entry["on_change"], fctx)

            for idx, d_entry in enumerate(svc_cfg.get("sync_dirs", [])):
                dctx = f"{ctx}.sync_dirs[{idx}]"
                for req in ("src", "dest", "owner", "mode", "sudo", "on_change"):
                    if req not in d_entry:
                        raise ValidationError(f"Missing required field {req!r} in {dctx}")
                if d_entry.get("delete", False):
                    validate_delete_dir_allowed(str(d_entry["dest"]))
                _normalize_on_change(d_entry["on_change"], dctx)


def resolve_service_order(
    host_name: str,
    services: dict[str, dict[str, Any]],
    selected_service: str | None = None,
) -> list[str]:
    """Return services for a host in deterministic topological order.

    Honors both `depends_on` edges and numeric `order` (lower runs first).
    """
    if selected_service is not None:
        if selected_service not in services:
            raise DeployError(
                f"Service {selected_service!r} not found on host {host_name!r}"
            )
        return [selected_service]

    names = list(services.keys())
    deps: dict[str, set[str]] = {}
    for name, cfg in services.items():
        raw_deps = cfg.get("depends_on", []) or []
        for dep in raw_deps:
            if dep not in services:
                raise ValidationError(
                    f"Service {host_name}.{name} depends on unknown service {dep!r}"
                )
        deps[name] = set(raw_deps)

    ordered: list[str] = []
    remaining = set(names)
    while remaining:
        ready = [n for n in remaining if not (deps[n] & remaining)]
        if not ready:
            raise ValidationError(
                f"Dependency cycle detected in services for host {host_name}: {sorted(remaining)}"
            )
        ready.sort(key=lambda n: (int(services[n].get("order", 50)), n))
        chosen = ready[0]
        ordered.append(chosen)
        remaining.remove(chosen)
    return ordered


def _expand_local_dest(dest: str) -> Path:
    if dest.startswith("~/"):
        return Path.home() / dest[2:]
    if dest == "~":
        return Path.home()
    return Path(dest)


def _remote_shell_dest_expr(dest: str) -> str:
    """Return a double-quoted shell expression expanding ~/ to $HOME safely."""
    if dest == "~":
        return '"$HOME"'
    if dest.startswith("~/"):
        rest = dest[2:]
        # Single-quote the literal suffix so only $HOME expands.
        return '"$HOME"/' + shlex.quote(rest)
    return shlex.quote(dest)


def _rsync_remote_dest(host: str, dest: str) -> str:
    """Format rsync remote destination using portable ~/ home expansion."""
    if dest.startswith("~/"):
        return f"{host}:{dest[2:]}"
    return f"{host}:{dest}"


def build_atomic_sudo_write_command(
    dest: str, owner: str, mode: str, transport: str, host: str
) -> list[str]:
    """Build the command list for atomic sibling-mktemp sudo file write via stdin.

    - Runs with umask 077 before mktemp.
    - Creates sibling temp file in the destination's parent directory (zero /tmp).
    - Installs trap to remove temp file on EXIT/INT/TERM/HUP.
    - Expands ~/ using the unprivileged user's $HOME BEFORE invoking sudo -n.
    - Uses portable mktemp/cat/chown/chmod/mv -f (works on GNU & uutils coreutils).
    """
    inner_script = (
        'set -eu; '
        'dest="$1"; owner="$2"; mode="$3"; '
        'dir=$(dirname "$dest"); base=$(basename "$dest"); '
        '[ -d "$dir" ] || install -d -m 0755 "$dir"; '
        'umask 077; '
        'tmp=$(mktemp "$dir/.${base}.XXXXXX"); '
        'trap \'rm -f "$tmp"\' EXIT; '
        'trap \'exit 129\' HUP; '
        'trap \'exit 130\' INT; '
        'trap \'exit 143\' TERM; '
        'cat > "$tmp"; '
        'chown "$owner" "$tmp"; '
        'chmod "$mode" "$tmp"; '
        'mv -f "$tmp" "$dest"; '
        'trap - EXIT HUP INT TERM'
    )

    if transport == "local":
        resolved_dest = str(_expand_local_dest(dest))
        return [
            "sudo",
            "-n",
            "sh",
            "-c",
            inner_script,
            "_",
            resolved_dest,
            owner,
            mode,
        ]

    # Remote SSH: expand $HOME in unprivileged outer shell before sudo -n.
    dest_expr = _remote_shell_dest_expr(dest)
    outer_cmd = (
        f"dest={dest_expr}; "
        f"exec sudo -n sh -c {shlex.quote(inner_script)} _ "
        f'"$dest" {shlex.quote(owner)} {shlex.quote(mode)}'
    )
    return ["ssh", "-o", "BatchMode=yes", host, outer_cmd]


def _normalize_mode_for_rsync(mode: str) -> str:
    m = str(mode).strip()
    if len(m) == 4 and m.startswith("0"):
        m = m[1:]
    return f"F{m}"


@dataclass
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[..., CommandResult]
HttpRequester = Callable[[str, str, float], tuple[int, str]]


def default_command_runner(
    cmd: list[str],
    *,
    input_bytes: bytes | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> CommandResult:
    proc = subprocess.run(
        cmd,
        input=input_bytes,
        capture_output=True,
        cwd=str(cwd) if cwd else None,
        env=env,
        check=False,
    )
    return CommandResult(
        returncode=proc.returncode,
        stdout=proc.stdout.decode("utf-8", errors="replace"),
        stderr=proc.stderr.decode("utf-8", errors="replace"),
    )


def default_http_requester(
    url: str, method: str = "GET", timeout: float = 5.0
) -> tuple[int, str]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read().decode("utf-8", errors="replace")


@dataclass
class ServiceApplyPlan:
    """Computed actions for a single service after syncing drifted files."""

    compose_up_full: bool = False
    compose_up_services: list[str] = field(default_factory=list)
    force_recreate_services: list[str] = field(default_factory=list)
    compose_restart_services: list[str] = field(default_factory=list)
    http_reloads: list[tuple[str, str | None]] = field(default_factory=list)
    daemon_reload_restart_units: list[str] = field(default_factory=list)
    systemd_reload_units: list[str] = field(default_factory=list)
    sysctl_paths: list[str] = field(default_factory=list)
    manual_reboots: list[str] = field(default_factory=list)

    def add_action(
        self,
        on_change: dict[str, Any],
        *,
        is_env_change: bool = False,
        force_recreate_on_env: Iterable[str] = (),
    ) -> None:
        action = on_change.get("action", "none")
        if action == "none":
            return
        if action == "compose_up":
            svcs = list(on_change.get("services") or [])
            if is_env_change:
                for fr in force_recreate_on_env:
                    if fr not in self.force_recreate_services:
                        self.force_recreate_services.append(fr)
            if not svcs:
                self.compose_up_full = True
            else:
                for s in svcs:
                    if s not in self.compose_up_services:
                        self.compose_up_services.append(s)
        elif action == "compose_restart":
            for s in on_change.get("services") or []:
                if s not in self.compose_restart_services:
                    self.compose_restart_services.append(s)
        elif action == "http_reload":
            url = str(on_change["url"])
            svc = on_change.get("service")
            entry = (url, str(svc) if svc else None)
            if entry not in self.http_reloads:
                self.http_reloads.append(entry)
        elif action == "daemon_reload_and_restart":
            units = list(on_change.get("units") or [])
            if on_change.get("unit"):
                units.append(str(on_change["unit"]))
            for u in units:
                if u not in self.daemon_reload_restart_units:
                    self.daemon_reload_restart_units.append(u)
        elif action == "systemd_reload":
            units = list(on_change.get("units") or [])
            if on_change.get("unit"):
                units.append(str(on_change["unit"]))
            for u in units:
                if u not in self.systemd_reload_units:
                    self.systemd_reload_units.append(u)
        elif action == "sysctl":
            p = str(on_change["path"])
            if p not in self.sysctl_paths:
                self.sysctl_paths.append(p)
        elif action == "manual_reboot_required":
            reason = str(
                on_change.get("reason", "Configuration change requires manual reboot")
            )
            if reason not in self.manual_reboots:
                self.manual_reboots.append(reason)

    def triggers_container_restart(self) -> bool:
        return bool(
            self.compose_up_full
            or self.compose_up_services
            or self.force_recreate_services
            or self.compose_restart_services
        )


def build_compose_reload_commands(
    plan: ServiceApplyPlan,
    compose_dir: str,
    transport: str,
    host: str,
) -> list[list[str]]:
    """Build exact docker compose reload/recreate commands for a ServiceApplyPlan."""
    raw_cmds: list[list[str]] = []
    recreated = set(plan.force_recreate_services)

    if plan.compose_up_full:
        raw_cmds.append(["docker", "compose", "up", "-d", "--remove-orphans"])

    if plan.force_recreate_services:
        raw_cmds.append(
            [
                "docker",
                "compose",
                "up",
                "-d",
                "--remove-orphans",
                "--no-deps",
                "--force-recreate",
                *plan.force_recreate_services,
            ]
        )

    normal_up = [
        s
        for s in plan.compose_up_services
        if s not in recreated and not plan.compose_up_full
    ]
    if normal_up:
        raw_cmds.append(
            [
                "docker",
                "compose",
                "up",
                "-d",
                "--remove-orphans",
                "--no-deps",
                *normal_up,
            ]
        )

    restart_svcs = [s for s in plan.compose_restart_services if s not in recreated]
    if restart_svcs:
        raw_cmds.append(["docker", "compose", "restart", *restart_svcs])

    wrapped: list[list[str]] = []
    for cmd in raw_cmds:
        if transport == "local":
            wrapped.append(cmd)
        else:
            cd_expr = _remote_shell_dest_expr(compose_dir)
            cmd_str = " ".join(shlex.quote(arg) for arg in cmd)
            wrapped.append(
                ["ssh", "-o", "BatchMode=yes", host, f"cd {cd_expr} && {cmd_str}"]
            )
    return wrapped


class Deployer:
    """Core deploy engine supporting --validate, --check, and --apply."""

    def __init__(
        self,
        *,
        repo_root: Path,
        manifest_path: Path,
        vault_path: Path,
        age_key_file: Path | None = None,
        runtime_dir: Path | None = None,
        mountinfo_path: str | Path = "/proc/self/mountinfo",
        runner: CommandRunner = default_command_runner,
        http_requester: HttpRequester = default_http_requester,
        out: Any = None,
        err: Any = None,
    ) -> None:
        self.repo_root = repo_root.resolve()
        self.manifest_path = manifest_path.resolve()
        self.vault_path = vault_path.resolve()
        self.age_key_file = age_key_file
        self.runtime_dir = runtime_dir or default_runtime_dir()
        self.mountinfo_path = mountinfo_path
        self.runner = runner
        self.http_requester = http_requester
        self.out = out if out is not None else sys.stdout
        self.err = err if err is not None else sys.stderr

        self.manifest = self._load_manifest()
        validate_manifest_schema(self.manifest)
        self.vault = decrypt_vault_in_memory(self.vault_path, self.age_key_file)
        self.redactor = SecretRedactor(self.vault)

    def _load_manifest(self) -> dict[str, Any]:
        if not self.manifest_path.is_file():
            raise DeployError(f"Manifest not found: {self.manifest_path}")
        try:
            raw = self.manifest_path.read_text(encoding="utf-8")
            data = load_yaml_safe(raw)
        except (OSError, yaml.YAMLError) as exc:
            raise ValidationError(
                f"Failed to parse deploy manifest {self.manifest_path}: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise ValidationError("deploy-manifest.yaml did not parse to a mapping")
        return data

    def _log(self, msg: str) -> None:
        self.out.write(self.redactor.redact(msg) + "\n")

    def _warn(self, msg: str) -> None:
        self.err.write(self.redactor.redact(msg) + "\n")

    def select_targets(
        self, host: str = "all", service: str | None = None
    ) -> list[tuple[str, list[str]]]:
        hosts_cfg = self.manifest["hosts"]
        if host == "all":
            if service is not None:
                matched = [
                    (h, [service])
                    for h, hcfg in hosts_cfg.items()
                    if service in hcfg["services"]
                ]
                if not matched:
                    raise DeployError(
                        f"Service {service!r} not found on any host in manifest"
                    )
                return matched
            return [
                (h, resolve_service_order(h, hcfg["services"]))
                for h, hcfg in hosts_cfg.items()
            ]

        if host not in hosts_cfg:
            raise DeployError(f"Unknown host {host!r} in manifest")
        return [(host, resolve_service_order(host, hosts_cfg[host]["services"], service))]

    def _stage_and_render_env_files(
        self, staging_root: Path, targets: list[tuple[str, list[str]]]
    ) -> dict[tuple[str, str, int], Path]:
        """Resolve all vault refs and write rendered .env / alloy.env files in tmpfs."""
        staged_envs: dict[tuple[str, str, int], Path] = {}
        for host_name, svc_names in targets:
            host_cfg = self.manifest["hosts"][host_name]
            for svc_name in svc_names:
                svc_cfg = host_cfg["services"][svc_name]
                # Validate guard URL template if present
                guard = svc_cfg.get("active_player_guard")
                if isinstance(guard, dict) and guard.get("url"):
                    interpolate_vault_string(str(guard["url"]), self.vault)

                for idx, env_entry in enumerate(svc_cfg.get("env_files", [])):
                    env_fmt = str(env_entry.get("format", "dotenv"))
                    rendered = render_env_content(
                        env_entry["vars"], self.vault, env_format=env_fmt
                    )
                    basename = posixpath.basename(str(env_entry["dest"]))
                    stage_path = (
                        staging_root
                        / "env"
                        / host_name
                        / svc_name
                        / f"{idx}_{basename}"
                    )
                    write_secret_file(stage_path, rendered, mode=0o600)
                    staged_envs[(host_name, svc_name, idx)] = stage_path
        return staged_envs

    def validate(
        self,
        *,
        host: str = "all",
        service: str | None = None,
        strict: bool = False,
        staging_root: Path | None = None,
    ) -> dict[str, int]:
        """Stage in tmpfs and run all applicable validators (zero live writes)."""
        targets = self.select_targets(host=host, service=service)
        if staging_root is None:
            with TmpfsStaging(
                runtime_dir=self.runtime_dir,
                mountinfo_path=self.mountinfo_path,
            ) as tmp_root:
                return self._validate_in_staging(
                    tmp_root, targets, strict=strict
                )
        return self._validate_in_staging(staging_root, targets, strict=strict)

    def _validate_in_staging(
        self,
        staging_root: Path,
        targets: list[tuple[str, list[str]]],
        *,
        strict: bool,
        staged_envs: dict[tuple[str, str, int], Path] | None = None,
    ) -> dict[str, int]:
        if staged_envs is None:
            staged_envs = self._stage_and_render_env_files(staging_root, targets)
        stats = {
            "env_files": len(staged_envs),
            "yaml_files": 0,
            "json_files": 0,
            "compose_stacks": 0,
            "alloy_configs": 0,
            "promtool_checks": 0,
            "amtool_checks": 0,
            "pending_sources": 0,
        }
        validated_alloy_srcs: set[str] = set()

        for host_name, svc_names in targets:
            host_cfg = self.manifest["hosts"][host_name]
            for svc_name in svc_names:
                svc_cfg = host_cfg["services"][svc_name]
                file_entries = list(svc_cfg.get("files", []))
                dir_entries = list(svc_cfg.get("sync_dirs", []))

                existing_sources: list[Path] = []
                missing_sources: list[str] = []
                for fe in file_entries:
                    p = self.repo_root / fe["src"]
                    if p.is_file():
                        existing_sources.append(p)
                    else:
                        missing_sources.append(fe["src"])
                for de in dir_entries:
                    p = self.repo_root / de["src"]
                    if p.is_dir():
                        existing_sources.append(p)
                    else:
                        missing_sources.append(de["src"])

                if missing_sources:
                    # Fail closed if strict OR if the service is partially populated.
                    if strict or existing_sources:
                        raise ValidationError(
                            f"Missing source path(s) for {host_name}.{svc_name}: "
                            + ", ".join(missing_sources)
                        )
                    stats["pending_sources"] += len(missing_sources)
                    self._warn(
                        f"[warn] {host_name}.{svc_name}: {len(missing_sources)} source(s) "
                        "not yet populated in repo (Phase 2 pending; use --strict to fail)"
                    )
                    continue

                # 1. YAML / JSON syntax validation (with custom !env_var SafeLoader)
                all_files_to_check: list[Path] = [
                    self.repo_root / fe["src"] for fe in file_entries
                ]
                for de in dir_entries:
                    dpath = self.repo_root / de["src"]
                    for child in sorted(dpath.rglob("*")):
                        if child.is_file():
                            all_files_to_check.append(child)

                for fpath in all_files_to_check:
                    suf = fpath.suffix.lower()
                    if suf in (".yml", ".yaml"):
                        try:
                            load_yaml_safe(fpath.read_text(encoding="utf-8"))
                        except Exception as exc:
                            raise ValidationError(
                                f"YAML validation failed for {fpath}: {exc}"
                            ) from exc
                        stats["yaml_files"] += 1
                    elif suf == ".json":
                        try:
                            json.loads(fpath.read_text(encoding="utf-8"))
                        except Exception as exc:
                            raise ValidationError(
                                f"JSON validation failed for {fpath}: {exc}"
                            ) from exc
                        stats["json_files"] += 1

                # 2. Compose stack validation in tmpfs mirror
                if svc_cfg.get("type") == "compose":
                    self._validate_compose_stack(
                        staging_root=staging_root,
                        host_name=host_name,
                        svc_name=svc_name,
                        svc_cfg=svc_cfg,
                        staged_envs=staged_envs,
                    )
                    stats["compose_stacks"] += 1

                # 3. Native Alloy validation (deduplicated per shared alloy config file)
                for fe in file_entries:
                    if str(fe["src"]).endswith(".alloy") and fe["src"] not in validated_alloy_srcs:
                        self._validate_alloy(
                            staging_root=staging_root,
                            src_rel=str(fe["src"]),
                            host_name=host_name,
                        )
                        validated_alloy_srcs.add(str(fe["src"]))
                        stats["alloy_configs"] += 1

                # 4. Containerized promtool / amtool validators
                validators = svc_cfg.get("validators") or []
                if "promtool" in validators:
                    self._validate_promtool(staging_root, host_name, svc_name, svc_cfg)
                    stats["promtool_checks"] += 1
                if "amtool" in validators:
                    self._validate_amtool(staging_root, host_name, svc_name, svc_cfg)
                    stats["amtool_checks"] += 1

        self._log(
            f"[validate] OK: env_files={stats['env_files']} "
            f"compose={stats['compose_stacks']} yaml={stats['yaml_files']} "
            f"json={stats['json_files']} alloy={stats['alloy_configs']} "
            f"promtool={stats['promtool_checks']} amtool={stats['amtool_checks']} "
            f"pending_sources={stats['pending_sources']}"
        )
        return stats

    def _validate_compose_stack(
        self,
        *,
        staging_root: Path,
        host_name: str,
        svc_name: str,
        svc_cfg: dict[str, Any],
        staged_envs: dict[tuple[str, str, int], Path],
    ) -> None:
        host_stage = staging_root / "validate" / host_name
        stack_stage = host_stage / svc_name
        stack_stage.mkdir(parents=True, exist_ok=True)

        if svc_cfg.get("uses_common_yml"):
            common_src = self.repo_root / "common" / "docker" / "common.yml"
            if not common_src.is_file():
                raise ValidationError(
                    f"{host_name}.{svc_name} requires common/docker/common.yml for validation"
                )
            shutil.copy2(common_src, host_stage / "common.yml")

        compose_src = self.repo_root / svc_cfg["compose_file"]
        compose_dst = stack_stage / "docker-compose.yml"
        shutil.copy2(compose_src, compose_dst)

        # Mirror relative files and sync_dirs inside compose_dir so relative binds/configs exist
        compose_dir = str(svc_cfg["compose_dir"]).rstrip("/")
        for fe in svc_cfg.get("files", []):
            dest = str(fe["dest"])
            if dest.startswith(compose_dir + "/"):
                rel = dest[len(compose_dir) + 1 :]
                target = stack_stage / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.repo_root / fe["src"], target)
        for de in svc_cfg.get("sync_dirs", []):
            dest = str(de["dest"]).rstrip("/")
            if dest.startswith(compose_dir + "/"):
                rel = dest[len(compose_dir) + 1 :]
                target = stack_stage / rel
                shutil.copytree(self.repo_root / de["src"], target, dirs_exist_ok=True)

        env_file_arg: Path | None = None
        for idx, env_entry in enumerate(svc_cfg.get("env_files", [])):
            dest = str(env_entry["dest"])
            if dest.startswith(compose_dir + "/"):
                rel = dest[len(compose_dir) + 1 :]
                target = stack_stage / rel
                src_env = staged_envs[(host_name, svc_name, idx)]
                write_secret_file(
                    target, src_env.read_text(encoding="utf-8"), mode=0o600
                )
                if rel == ".env":
                    env_file_arg = target

        cmd = ["docker", "compose", "-f", str(compose_dst)]
        if env_file_arg is not None:
            cmd.extend(["--env-file", str(env_file_arg)])
        cmd.extend(["config", "--quiet"])

        res = self.runner(cmd, cwd=stack_stage)
        if res.returncode != 0:
            raise ValidationError(
                f"docker compose config failed for {host_name}.{svc_name}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _validate_alloy(
        self, *, staging_root: Path, src_rel: str, host_name: str
    ) -> None:
        staged = staging_root / "validate" / "alloy" / Path(src_rel).name
        staged.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.repo_root / src_rel, staged)

        env = os.environ.copy()
        env["HOSTNAME"] = host_name
        env["LOKI_URL"] = "http://127.0.0.1:3100/loki/api/v1/push"
        res = self.runner(["alloy", "validate", str(staged)], env=env)
        if res.returncode != 0:
            raise ValidationError(
                f"alloy validate failed for {src_rel}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _validate_promtool(
        self,
        staging_root: Path,
        host_name: str,
        svc_name: str,
        svc_cfg: dict[str, Any],
    ) -> None:
        prom_image = self.manifest.get("validators", {}).get(
            "prometheus_image", "prom/prometheus:v3.17.0"
        )
        prom_stage = staging_root / "validate" / host_name / svc_name / "prom-check"
        prom_etc = prom_stage / "prometheus"
        prom_sd = prom_stage / "prometheus-sd"
        prom_etc.mkdir(parents=True, exist_ok=True)
        prom_sd.mkdir(parents=True, exist_ok=True)

        compose_dir = str(svc_cfg["compose_dir"]).rstrip("/")
        prom_prefix = compose_dir + "/prometheus/"
        for fe in svc_cfg.get("files", []):
            dest = str(fe["dest"])
            if dest.startswith(prom_prefix):
                rel = dest[len(prom_prefix) :]
                dst = prom_etc / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.repo_root / fe["src"], dst)
        for de in svc_cfg.get("sync_dirs", []):
            dest = str(de["dest"]).rstrip("/")
            prom_dir_no_slash = prom_prefix.rstrip("/")
            if dest == prom_dir_no_slash or dest.startswith(prom_prefix):
                rel = dest[len(prom_prefix) :] if dest.startswith(prom_prefix) else ""
                dst_dir = prom_etc / rel if rel else prom_etc
                shutil.copytree(self.repo_root / de["src"], dst_dir, dirs_exist_ok=True)

        # Render stub/resolved file_sd target so promtool validates file_sd_configs
        sd_content = "- targets:\n    - https://example.invalid/health\n"
        (prom_sd / "public-https.yml").write_text(sd_content, encoding="utf-8")

        uid_gid = f"{os.getuid()}:{os.getgid()}"
        cmd = [
            "docker",
            "run",
            "--rm",
            "--user",
            uid_gid,
            "--entrypoint",
            "promtool",
            "-v",
            f"{prom_etc}:/etc/prometheus:ro",
            "-v",
            f"{prom_sd}:/etc/prometheus-sd:ro",
            prom_image,
            "check",
            "config",
            "/etc/prometheus/prometheus.yml",
        ]
        res = self.runner(cmd)
        if res.returncode != 0:
            raise ValidationError(
                f"promtool check config failed for {host_name}.{svc_name}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _validate_amtool(
        self,
        staging_root: Path,
        host_name: str,
        svc_name: str,
        svc_cfg: dict[str, Any],
    ) -> None:
        am_image = self.manifest.get("validators", {}).get(
            "alertmanager_image", "prom/alertmanager:v0.35.1"
        )
        am_stage = staging_root / "validate" / host_name / svc_name / "am-check"
        am_etc = am_stage / "alertmanager"
        am_templates = am_etc / "templates"
        am_secrets = am_stage / "secrets"
        am_templates.mkdir(parents=True, exist_ok=True)
        am_secrets.mkdir(parents=True, exist_ok=True)

        compose_dir = str(svc_cfg["compose_dir"]).rstrip("/")
        am_prefix = compose_dir + "/alertmanager/"
        for fe in svc_cfg.get("files", []):
            dest = str(fe["dest"])
            if dest.startswith(am_prefix):
                rel = dest[len(am_prefix) :]
                dst = am_etc / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(self.repo_root / fe["src"], dst)

        # Stub mounted secret files & inline grafana.tmpl for amtool check-config
        write_secret_file(
            am_secrets / "discord_alerts_webhook",
            "https://example.invalid/webhook\n",
            mode=0o600,
        )
        write_secret_file(
            am_secrets / "healthchecks_watchdog_url",
            "https://example.invalid/ping\n",
            mode=0o600,
        )
        (am_templates / "grafana.tmpl").write_text(
            '{{ define "grafana.url" }}http://127.0.0.1:3000{{ end }}\n',
            encoding="utf-8",
        )

        uid_gid = f"{os.getuid()}:{os.getgid()}"
        cmd = [
            "docker",
            "run",
            "--rm",
            "--user",
            uid_gid,
            "--entrypoint",
            "amtool",
            "-v",
            f"{am_etc}:/etc/alertmanager:ro",
            "-v",
            f"{am_secrets}:/run/secrets:ro",
            am_image,
            "check-config",
            "/etc/alertmanager/alertmanager.yml",
        ]
        res = self.runner(cmd)
        if res.returncode != 0:
            raise ValidationError(
                f"amtool check-config failed for {host_name}.{svc_name}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _is_interactive_sudo(
        self, host_cfg: dict[str, Any], entry: dict[str, Any]
    ) -> bool:
        if not entry.get("sudo", False):
            return False
        return bool(
            entry.get("interactive_sudo", False)
            or host_cfg.get("interactive_sudo", False)
        )

    def _read_target_file(
        self,
        *,
        host_name: str,
        transport: str,
        dest: str,
        use_sudo: bool,
        interactive_sudo: bool,
    ) -> tuple[str | None, str | None]:
        """Read current live file content. Returns (content_or_None, skip_reason)."""
        if transport == "local":
            local_path = _expand_local_dest(dest)
            if not use_sudo:
                if not local_path.is_file():
                    return None, None
                return (
                    local_path.read_bytes().decode("utf-8", errors="replace"),
                    None,
                )
            if interactive_sudo:
                try:
                    if local_path.is_file():
                        return (
                            local_path.read_bytes().decode("utf-8", errors="replace"),
                            None,
                        )
                    return None, None
                except PermissionError:
                    return None, "interactive sudo required to read target"
            res = self.runner(
                [
                    "sudo",
                    "-n",
                    "sh",
                    "-c",
                    'if [ -f "$1" ]; then cat "$1"; else exit 44; fi',
                    "_",
                    str(local_path),
                ]
            )
            if res.returncode == 44:
                return None, None
            if res.returncode != 0:
                raise DeployError(
                    f"Failed reading {host_name}:{dest} via sudo -n: "
                    + self.redactor.redact(res.stderr.strip())
                )
            return res.stdout, None

        dest_expr = _remote_shell_dest_expr(dest)
        if use_sudo and not interactive_sudo:
            script = (
                f"dest={dest_expr}; "
                'sudo -n sh -c \'if [ -f "$1" ]; then cat "$1"; else exit 44; fi\' _ "$dest"'
            )
        else:
            # Non-sudo, or interactive_sudo (best-effort unprivileged read; skip if 0600 root)
            script = (
                f"dest={dest_expr}; "
                'if [ ! -e "$dest" ]; then exit 44; '
                'elif [ -r "$dest" ]; then cat "$dest"; '
                'else exit 45; fi'
            )

        res = self.runner(["ssh", "-o", "BatchMode=yes", host_name, script])
        if res.returncode == 44:
            return None, None
        if res.returncode == 45 and interactive_sudo:
            return None, "interactive sudo required to read target"
        if res.returncode != 0:
            raise DeployError(
                f"Failed reading {host_name}:{dest} over SSH: "
                + self.redactor.redact(res.stderr.strip())
            )
        return res.stdout, None

    def _list_target_dir_files(
        self, *, host_name: str, transport: str, dest: str
    ) -> list[str]:
        """List relative file paths under a live sync_dir target."""
        if transport == "local":
            p = _expand_local_dest(dest)
            if not p.is_dir():
                return []
            return sorted(
                str(f.relative_to(p)) for f in p.rglob("*") if f.is_file()
            )

        dest_expr = _remote_shell_dest_expr(dest)
        script = (
            f"d={dest_expr}; "
            'if [ -d "$d" ]; then cd "$d" && find . -type f | sed "s|^\\./||" | sort; fi'
        )
        res = self.runner(["ssh", "-o", "BatchMode=yes", host_name, script])
        if res.returncode != 0:
            raise DeployError(
                f"Failed listing {host_name}:{dest} over SSH: "
                + self.redactor.redact(res.stderr.strip())
            )
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]

    def _compute_content_diff(
        self,
        *,
        label: str,
        current: str | None,
        desired: str,
        is_env_file: bool = False,
    ) -> str | None:
        """Return a redacted unified diff string if content differs, else None."""
        if current is not None:
            cur_hash = hashlib.sha256(current.encode("utf-8")).hexdigest()
            des_hash = hashlib.sha256(desired.encode("utf-8")).hexdigest()
            if cur_hash == des_hash:
                return None

        cur_lines = [] if current is None else current.splitlines(keepends=True)
        des_lines = desired.splitlines(keepends=True)
        diff_lines = list(
            difflib.unified_diff(
                cur_lines,
                des_lines,
                fromfile=f"live/{label}" if current is not None else "/dev/null",
                tofile=f"desired/{label}",
            )
        )
        if not diff_lines:
            if current is None:
                return self.redactor.redact(
                    f"--- /dev/null\n+++ desired/{label}\n@@ -0,0 +0,0 @@\n"
                )
            return None

        if is_env_file:
            masked_lines: list[str] = []
            for line in diff_lines:
                if line.startswith(("--- ", "+++ ", "@@ ")):
                    masked_lines.append(line)
                    continue
                m = ENV_DIFF_LINE_RE.match(line)
                if m:
                    masked_lines.append(
                        f"{m.group(1)}{m.group(2)}{SecretRedactor.MARKER}{m.group(4)}"
                    )
                else:
                    masked_lines.append(line)
            diff_lines = masked_lines

        return self.redactor.redact("".join(diff_lines))

    def check(
        self,
        *,
        host: str = "all",
        service: str | None = None,
    ) -> int:
        """Strictly read-only redacted content diff. Returns 0 if clean, 2 on drift."""
        targets = self.select_targets(host=host, service=service)
        drift_count = 0

        with TmpfsStaging(
            runtime_dir=self.runtime_dir,
            mountinfo_path=self.mountinfo_path,
        ) as staging_root:
            staged_envs = self._stage_and_render_env_files(staging_root, targets)

            for host_name, svc_names in targets:
                host_cfg = self.manifest["hosts"][host_name]
                transport = host_cfg.get("transport", "ssh")
                for svc_name in svc_names:
                    svc_cfg = host_cfg["services"][svc_name]

                    # Diff rendered env files
                    for idx, env_entry in enumerate(svc_cfg.get("env_files", [])):
                        dest = str(env_entry["dest"])
                        desired = staged_envs[(host_name, svc_name, idx)].read_text(
                            encoding="utf-8"
                        )
                        current, skip_reason = self._read_target_file(
                            host_name=host_name,
                            transport=transport,
                            dest=dest,
                            use_sudo=bool(env_entry.get("sudo", False)),
                            interactive_sudo=self._is_interactive_sudo(
                                host_cfg, env_entry
                            ),
                        )
                        if skip_reason:
                            self._warn(f"[skip] {host_name}:{dest} ({skip_reason})")
                            continue
                        diff = self._compute_content_diff(
                            label=f"{host_name}:{dest}",
                            current=current,
                            desired=desired,
                            is_env_file=True,
                        )
                        if diff:
                            drift_count += 1
                            self._log(diff.rstrip("\n"))

                    # Diff explicit per-file entries
                    for fe in svc_cfg.get("files", []):
                        src_path = self.repo_root / fe["src"]
                        if not src_path.is_file():
                            raise DeployError(f"Missing source file: {src_path}")
                        dest = str(fe["dest"])
                        desired = src_path.read_bytes().decode(
                            "utf-8", errors="replace"
                        )
                        current, skip_reason = self._read_target_file(
                            host_name=host_name,
                            transport=transport,
                            dest=dest,
                            use_sudo=bool(fe.get("sudo", False)),
                            interactive_sudo=self._is_interactive_sudo(host_cfg, fe),
                        )
                        if skip_reason:
                            self._warn(f"[skip] {host_name}:{dest} ({skip_reason})")
                            continue
                        diff = self._compute_content_diff(
                            label=f"{host_name}:{dest}",
                            current=current,
                            desired=desired,
                        )
                        if diff:
                            drift_count += 1
                            self._log(diff.rstrip("\n"))

                    # Diff allowlisted sync_dirs
                    for de in svc_cfg.get("sync_dirs", []):
                        src_dir = self.repo_root / de["src"]
                        if not src_dir.is_dir():
                            raise DeployError(f"Missing source directory: {src_dir}")
                        dest_dir = str(de["dest"]).rstrip("/")
                        desired_rels = sorted(
                            str(f.relative_to(src_dir))
                            for f in src_dir.rglob("*")
                            if f.is_file()
                        )
                        live_rels = self._list_target_dir_files(
                            host_name=host_name,
                            transport=transport,
                            dest=dest_dir,
                        )
                        for rel in desired_rels:
                            desired = (src_dir / rel).read_bytes().decode(
                                "utf-8", errors="replace"
                            )
                            current, skip_reason = self._read_target_file(
                                host_name=host_name,
                                transport=transport,
                                dest=f"{dest_dir}/{rel}",
                                use_sudo=bool(de.get("sudo", False)),
                                interactive_sudo=self._is_interactive_sudo(host_cfg, de),
                            )
                            if skip_reason:
                                self._warn(
                                    f"[skip] {host_name}:{dest_dir}/{rel} ({skip_reason})"
                                )
                                continue
                            diff = self._compute_content_diff(
                                label=f"{host_name}:{dest_dir}/{rel}",
                                current=current,
                                desired=desired,
                            )
                            if diff:
                                drift_count += 1
                                self._log(diff.rstrip("\n"))
                        if de.get("delete", False):
                            extras = sorted(set(live_rels) - set(desired_rels))
                            for extra in extras:
                                drift_count += 1
                                self._log(
                                    f"[delete] {host_name}:{dest_dir}/{extra} (extraneous leaf file)"
                                )

        if drift_count > 0:
            self._log(f"[check] Drift detected ({drift_count} file(s) differ)")
            return 2
        self._log("[check] Zero drift detected")
        return 0

    def check_active_player_guard(
        self,
        *,
        host_name: str,
        svc_name: str,
        guard_cfg: dict[str, Any],
        force: bool,
    ) -> None:
        """Check active player endpoint (e.g. Valheim status.json) before restart."""
        if not guard_cfg.get("enabled", False):
            return
        url = interpolate_vault_string(str(guard_cfg["url"]), self.vault)
        field_name = str(guard_cfg.get("field", "player_count"))
        abort_if_gt = int(guard_cfg.get("abort_if_gt", 0))

        try:
            status, body = self.http_requester(url, "GET", 5.0)
            if status < 200 or status >= 300:
                raise DeployError(f"HTTP {status} from status endpoint")
            payload = json.loads(body)
            if not isinstance(payload, dict) or field_name not in payload:
                raise DeployError(
                    f"Status payload missing required field {field_name!r}"
                )
            raw_players = payload[field_name]
            if isinstance(raw_players, bool) or raw_players is None:
                raise DeployError(
                    f"Status field {field_name!r} has invalid type {type(raw_players).__name__}"
                )
            if isinstance(raw_players, int) and raw_players >= 0:
                players = raw_players
            elif isinstance(raw_players, str) and re.fullmatch(r"\s*\d+\s*", raw_players):
                players = int(raw_players.strip())
            else:
                raise DeployError(
                    f"Status field {field_name!r} is not a non-negative integer"
                )
        except Exception as exc:
            redacted_exc = self.redactor.redact(str(exc))
            if force:
                self._warn(
                    f"[warn] {host_name}.{svc_name}: active_player_guard check failed "
                    f"({redacted_exc}); proceeding due to --force"
                )
                return
            raise ActivePlayerGuardError(
                f"Aborting {host_name}.{svc_name}: active_player_guard check failed "
                f"({redacted_exc}); pass --force to override"
            ) from exc

        if players > abort_if_gt:
            if force:
                self._warn(
                    f"[warn] {host_name}.{svc_name}: {players} active player(s) online; "
                    "proceeding due to --force"
                )
                return
            raise ActivePlayerGuardError(
                f"Aborting {host_name}.{svc_name}: {players} active player(s) online "
                "(pass --force to override)"
            )

    def _sync_regular_file(
        self,
        *,
        host_name: str,
        transport: str,
        src_path: Path,
        dest: str,
        mode: str,
    ) -> None:
        rsync_chmod = _normalize_mode_for_rsync(mode)
        if transport == "local":
            local_dst = _expand_local_dest(dest)
            _ensure_local_dir_0755(local_dst.parent)
            cmd = ["rsync", "-a", f"--chmod={rsync_chmod}", str(src_path), str(local_dst)]
        else:
            parent_dir = posixpath.dirname(dest)
            if parent_dir and parent_dir not in (".", "~"):
                mk_res = self.runner(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        host_name,
                        f"mkdir -p {_remote_shell_dest_expr(parent_dir)}",
                    ]
                )
                if mk_res.returncode != 0:
                    raise DeployError(
                        f"Failed creating parent dir on {host_name}:{parent_dir}: "
                        + self.redactor.redact(mk_res.stderr)
                    )
            cmd = [
                "rsync",
                "-a",
                f"--chmod={rsync_chmod}",
                "-e",
                "ssh -o BatchMode=yes",
                str(src_path),
                _rsync_remote_dest(host_name, dest),
            ]
        res = self.runner(cmd)
        if res.returncode != 0:
            raise DeployError(
                f"rsync failed for {host_name}:{dest}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _sync_sudo_atomic_file(
        self,
        *,
        host_name: str,
        transport: str,
        content_bytes: bytes,
        dest: str,
        owner: str,
        mode: str,
    ) -> None:
        cmd = build_atomic_sudo_write_command(
            dest=dest,
            owner=owner,
            mode=mode,
            transport=transport,
            host=host_name,
        )
        res = self.runner(cmd, input_bytes=content_bytes)
        if res.returncode != 0:
            raise DeployError(
                f"Atomic sudo write failed for {host_name}:{dest}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _sync_directory(
        self,
        *,
        host_name: str,
        transport: str,
        src_dir: Path,
        dest: str,
        mode: str,
        delete: bool,
    ) -> None:
        if delete:
            validate_delete_dir_allowed(dest)
        rsync_chmod = _normalize_mode_for_rsync(mode)
        src_str = str(src_dir).rstrip("/") + "/"
        dest_clean = dest.rstrip("/") + "/"
        flags = ["rsync", "-a", f"--chmod={rsync_chmod}"]
        if delete:
            flags.append("--delete")

        if transport == "local":
            local_dst = _expand_local_dest(dest.rstrip("/"))
            _ensure_local_dir_0755(local_dst)
            cmd = [*flags, src_str, str(local_dst).rstrip("/") + "/"]
        else:
            mk_res = self.runner(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    host_name,
                    f"mkdir -p {_remote_shell_dest_expr(dest.rstrip('/'))}",
                ]
            )
            if mk_res.returncode != 0:
                raise DeployError(
                    f"Failed creating dir on {host_name}:{dest}: "
                    + self.redactor.redact(mk_res.stderr)
                )
            cmd = [
                *flags,
                "-e",
                "ssh -o BatchMode=yes",
                src_str,
                _rsync_remote_dest(host_name, dest_clean),
            ]
        res = self.runner(cmd)
        if res.returncode != 0:
            raise DeployError(
                f"Directory rsync failed for {host_name}:{dest}: "
                + self.redactor.redact(res.stderr or res.stdout)
            )

    def _execute_service_plan(
        self,
        *,
        host_name: str,
        transport: str,
        svc_name: str,
        svc_cfg: dict[str, Any],
        plan: ServiceApplyPlan,
    ) -> None:
        compose_dir = str(svc_cfg.get("compose_dir", ""))
        recreated = set(plan.force_recreate_services)

        # 1. Compose up / force-recreate / restart
        if compose_dir:
            compose_cmds = build_compose_reload_commands(
                plan, compose_dir=compose_dir, transport=transport, host=host_name
            )
            local_cwd = _expand_local_dest(compose_dir) if transport == "local" else None
            for cmd in compose_cmds:
                res = self.runner(cmd, cwd=local_cwd)
                if res.returncode != 0:
                    raise DeployError(
                        f"Compose reload failed on {host_name}.{svc_name}: "
                        + self.redactor.redact(res.stderr or res.stdout)
                    )

        # 2. HTTP reloads (skip if owning container was already recreated)
        for url_tpl, target_svc in plan.http_reloads:
            if target_svc and target_svc in recreated:
                continue
            url = interpolate_vault_string(url_tpl, self.vault)
            if transport == "local":
                try:
                    status, body = self.http_requester(url, "POST", 10.0)
                except Exception as exc:
                    raise DeployError(
                        f"HTTP reload failed for {host_name}.{svc_name}: "
                        + self.redactor.redact(str(exc))
                    ) from exc
                if status < 200 or status >= 300:
                    raise DeployError(
                        f"HTTP reload failed for {host_name}.{svc_name} (status {status}): "
                        + self.redactor.redact(body)
                    )
            else:
                res = self.runner(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        host_name,
                        f"curl -fsS -X POST {shlex.quote(url)}",
                    ]
                )
                if res.returncode != 0:
                    raise DeployError(
                        f"Remote HTTP reload failed on {host_name}.{svc_name}: "
                        + self.redactor.redact(res.stderr or res.stdout)
                    )

        # 3. systemd daemon-reload + restart (supersedes reload for same unit)
        restarted_units = set(plan.daemon_reload_restart_units)
        if plan.daemon_reload_restart_units:
            units_str = " ".join(
                shlex.quote(u) for u in plan.daemon_reload_restart_units
            )
            if transport == "local":
                res1 = self.runner(["sudo", "-n", "systemctl", "daemon-reload"])
                if res1.returncode != 0:
                    raise DeployError(
                        f"systemctl daemon-reload failed on {host_name}: "
                        + self.redactor.redact(res1.stderr)
                    )
                res2 = self.runner(
                    ["sudo", "-n", "systemctl", "restart", *plan.daemon_reload_restart_units]
                )
                if res2.returncode != 0:
                    raise DeployError(
                        f"systemctl restart failed on {host_name}: "
                        + self.redactor.redact(res2.stderr)
                    )
            else:
                res = self.runner(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        host_name,
                        f"sudo -n systemctl daemon-reload && sudo -n systemctl restart {units_str}",
                    ]
                )
                if res.returncode != 0:
                    raise DeployError(
                        f"Remote systemctl daemon-reload/restart failed on {host_name}: "
                        + self.redactor.redact(res.stderr)
                    )

        # 4. systemd reload
        reload_units = [
            u for u in plan.systemd_reload_units if u not in restarted_units
        ]
        if reload_units:
            if transport == "local":
                res = self.runner(["sudo", "-n", "systemctl", "reload", *reload_units])
            else:
                units_str = " ".join(shlex.quote(u) for u in reload_units)
                res = self.runner(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        host_name,
                        f"sudo -n systemctl reload {units_str}",
                    ]
                )
            if res.returncode != 0:
                raise DeployError(
                    f"systemctl reload failed on {host_name}: "
                    + self.redactor.redact(res.stderr)
                )

        # 5. sysctl
        for sysctl_path in plan.sysctl_paths:
            if transport == "local":
                res = self.runner(["sudo", "-n", "sysctl", "-p", sysctl_path])
            else:
                res = self.runner(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        host_name,
                        f"sudo -n sysctl -p {shlex.quote(sysctl_path)}",
                    ]
                )
            if res.returncode != 0:
                raise DeployError(
                    f"sysctl -p failed on {host_name} for {sysctl_path}: "
                    + self.redactor.redact(res.stderr)
                )

        # 6. manual reboot warnings
        for reason in plan.manual_reboots:
            self._warn(
                f"[ACTION REQUIRED] Manual reboot required on {host_name}: {reason}"
            )

    def apply(
        self,
        *,
        host: str = "all",
        service: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Acquire exclusive flock -> strict validate -> atomic sync -> targeted reload."""
        targets = self.select_targets(host=host, service=service)
        summary: dict[str, Any] = {
            "synced_files": [],
            "skipped_interactive_sudo": [],
            "applied_services": [],
        }

        os.umask(0o077)
        require_uid = os.getuid() if self.runtime_dir == default_runtime_dir() else None
        verified_root = verify_tmpfs_mount(
            self.runtime_dir,
            mountinfo_path=self.mountinfo_path,
            require_uid=require_uid,
        )
        lock_path = verified_root / "homelab-deploy.lock"

        with DeployLock(lock_path), TmpfsStaging(
            runtime_dir=self.runtime_dir,
            mountinfo_path=self.mountinfo_path,
        ) as staging_root:
            # Stage rendered env files once and run mandatory strict pre-apply validation
            staged_envs = self._stage_and_render_env_files(staging_root, targets)
            self._validate_in_staging(
                staging_root, targets, strict=True, staged_envs=staged_envs
            )

            for host_name, svc_names in targets:
                host_cfg = self.manifest["hosts"][host_name]
                transport = host_cfg.get("transport", "ssh")

                for svc_name in svc_names:
                    svc_cfg = host_cfg["services"][svc_name]
                    plan = ServiceApplyPlan()
                    pending_writes: list[tuple[str, dict[str, Any], Path | None, str]] = []
                    pending_dirs: list[tuple[dict[str, Any], Path]] = []

                    # 1. Determine changed env_files
                    for idx, env_entry in enumerate(svc_cfg.get("env_files", [])):
                        dest = str(env_entry["dest"])
                        if self._is_interactive_sudo(host_cfg, env_entry):
                            self._warn(
                                f"[skip: interactive sudo required] {host_name}:{dest}"
                            )
                            summary["skipped_interactive_sudo"].append(
                                f"{host_name}:{dest}"
                            )
                            continue
                        stage_path = staged_envs[(host_name, svc_name, idx)]
                        desired = stage_path.read_text(encoding="utf-8")
                        current, _ = self._read_target_file(
                            host_name=host_name,
                            transport=transport,
                            dest=dest,
                            use_sudo=bool(env_entry.get("sudo", False)),
                            interactive_sudo=False,
                        )
                        if current is None or current != desired:
                            pending_writes.append(("env", env_entry, stage_path, desired))
                            fr_svcs = list(
                                env_entry.get("force_recreate_on_env_change")
                                or svc_cfg.get("force_recreate_on_env_change")
                                or []
                            )
                            plan.add_action(
                                _normalize_on_change(
                                    env_entry["on_change"], f"{host_name}.{svc_name}"
                                ),
                                is_env_change=True,
                                force_recreate_on_env=fr_svcs,
                            )

                    # 2. Determine changed explicit files
                    for fe in svc_cfg.get("files", []):
                        dest = str(fe["dest"])
                        if self._is_interactive_sudo(host_cfg, fe):
                            self._warn(
                                f"[skip: interactive sudo required] {host_name}:{dest}"
                            )
                            summary["skipped_interactive_sudo"].append(
                                f"{host_name}:{dest}"
                            )
                            continue
                        src_path = self.repo_root / fe["src"]
                        desired = src_path.read_bytes().decode(
                            "utf-8", errors="replace"
                        )
                        current, _ = self._read_target_file(
                            host_name=host_name,
                            transport=transport,
                            dest=dest,
                            use_sudo=bool(fe.get("sudo", False)),
                            interactive_sudo=False,
                        )
                        if current is None or current != desired:
                            pending_writes.append(("file", fe, src_path, desired))
                            plan.add_action(
                                _normalize_on_change(
                                    fe["on_change"], f"{host_name}.{svc_name}"
                                )
                            )

                    # 3. Determine changed sync_dirs
                    for de in svc_cfg.get("sync_dirs", []):
                        dest_dir = str(de["dest"]).rstrip("/")
                        if self._is_interactive_sudo(host_cfg, de):
                            self._warn(
                                f"[skip: interactive sudo required] {host_name}:{dest_dir}"
                            )
                            summary["skipped_interactive_sudo"].append(
                                f"{host_name}:{dest_dir}"
                            )
                            continue
                        src_dir = self.repo_root / de["src"]
                        desired_rels = sorted(
                            str(f.relative_to(src_dir))
                            for f in src_dir.rglob("*")
                            if f.is_file()
                        )
                        live_rels = self._list_target_dir_files(
                            host_name=host_name, transport=transport, dest=dest_dir
                        )
                        dir_changed = bool(
                            de.get("delete", False)
                            and (set(live_rels) - set(desired_rels))
                        )
                        if not dir_changed:
                            for rel in desired_rels:
                                desired = (src_dir / rel).read_bytes().decode(
                                    "utf-8", errors="replace"
                                )
                                current, _ = self._read_target_file(
                                    host_name=host_name,
                                    transport=transport,
                                    dest=f"{dest_dir}/{rel}",
                                    use_sudo=bool(de.get("sudo", False)),
                                    interactive_sudo=False,
                                )
                                if current is None or current != desired:
                                    dir_changed = True
                                    break
                        if dir_changed:
                            pending_dirs.append((de, src_dir))
                            plan.add_action(
                                _normalize_on_change(
                                    de["on_change"], f"{host_name}.{svc_name}"
                                )
                            )

                    if not pending_writes and not pending_dirs:
                        continue

                    # 4. Active-player guard BEFORE syncing/restarting guarded stacks
                    guard_cfg = svc_cfg.get("active_player_guard")
                    if (
                        isinstance(guard_cfg, dict)
                        and guard_cfg.get("enabled", False)
                        and plan.triggers_container_restart()
                    ):
                        self.check_active_player_guard(
                            host_name=host_name,
                            svc_name=svc_name,
                            guard_cfg=guard_cfg,
                            force=force,
                        )

                    # 5. Execute file & directory syncs
                    for kind, entry, src_path, desired in pending_writes:
                        dest = str(entry["dest"])
                        mode = str(entry["mode"])
                        owner = str(entry["owner"])
                        use_sudo = bool(entry.get("sudo", False))
                        atomic_stdin = bool(entry.get("atomic_stdin", False))

                        if use_sudo or atomic_stdin:
                            raw_bytes = (
                                src_path.read_bytes()
                                if src_path is not None
                                else desired.encode("utf-8")
                            )
                            self._sync_sudo_atomic_file(
                                host_name=host_name,
                                transport=transport,
                                content_bytes=raw_bytes,
                                dest=dest,
                                owner=owner,
                                mode=mode,
                            )
                        else:
                            assert src_path is not None
                            self._sync_regular_file(
                                host_name=host_name,
                                transport=transport,
                                src_path=src_path,
                                dest=dest,
                                mode=mode,
                            )
                        summary["synced_files"].append(f"{host_name}:{dest}")
                        self._log(f"[sync] {host_name}:{dest} ({kind})")

                    for de, src_dir in pending_dirs:
                        dest_dir = str(de["dest"])
                        self._sync_directory(
                            host_name=host_name,
                            transport=transport,
                            src_dir=src_dir,
                            dest=dest_dir,
                            mode=str(de["mode"]),
                            delete=bool(de.get("delete", False)),
                        )
                        summary["synced_files"].append(f"{host_name}:{dest_dir}")
                        self._log(f"[sync-dir] {host_name}:{dest_dir}")

                    # 6. Execute targeted on_change reload matrix
                    self._execute_service_plan(
                        host_name=host_name,
                        transport=transport,
                        svc_name=svc_name,
                        svc_cfg=svc_cfg,
                        plan=plan,
                    )
                    summary["applied_services"].append(f"{host_name}.{svc_name}")

        self._log(
            f"[apply] Completed: {len(summary['synced_files'])} synced, "
            f"{len(summary['applied_services'])} service(s) reloaded, "
            f"{len(summary['skipped_interactive_sudo'])} skipped (interactive sudo)"
        )
        return summary


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Declarative GitOps deploy pipeline for the homelab fleet."
    )
    parser.add_argument(
        "--host",
        default="all",
        help="Target host name from deploy-manifest.yaml, or 'all' (default: all)",
    )
    parser.add_argument(
        "--service",
        default=None,
        help="Optional single service name to target",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--check",
        "--dry-run",
        dest="mode",
        action="store_const",
        const="check",
        help="Read-only redacted content diff (exits 2 on drift, 0 when clean)",
    )
    mode_group.add_argument(
        "--validate",
        dest="mode",
        action="store_const",
        const="validate",
        help="Stage in verified tmpfs and run all config validators (zero live writes)",
    )
    mode_group.add_argument(
        "--apply",
        dest="mode",
        action="store_const",
        const="apply",
        help="Acquire lock, strict validate, atomic sync, and run reload matrix",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail closed on missing source files during --validate (always on for --apply)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Override active-player guard (e.g. Valheim player_count > 0)",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Override repository root directory (default: parent of scripts/)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Override deploy-manifest.yaml path",
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=None,
        help="Override secrets.sops.yaml path",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if os.geteuid() == 0:
        sys.stderr.write(
            "Error: deploy.py must NOT run as root (run unprivileged; "
            "root-owned targets are elevated individually via sudo -n).\n"
        )
        return 1

    os.umask(0o077)
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = (
        args.repo.resolve()
        if args.repo is not None
        else Path(__file__).resolve().parent.parent
    )
    manifest_path = args.manifest or (repo_root / "deploy-manifest.yaml")
    vault_path = args.vault or (repo_root / "secrets.sops.yaml")

    deployer: Deployer | None = None
    try:
        deployer = Deployer(
            repo_root=repo_root,
            manifest_path=manifest_path,
            vault_path=vault_path,
        )
        if args.mode == "validate":
            deployer.validate(
                host=args.host, service=args.service, strict=args.strict
            )
            return 0
        if args.mode == "check":
            return deployer.check(host=args.host, service=args.service)
        if args.mode == "apply":
            deployer.apply(
                host=args.host, service=args.service, force=args.force
            )
            return 0
    except DeployError as exc:
        msg = (
            deployer.redactor.redact(str(exc))
            if deployer is not None
            else str(exc)
        )
        sys.stderr.write(f"Error: {msg}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
