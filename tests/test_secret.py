#!/usr/bin/env python3
"""Unit tests for scripts/secret using a disposable age key & SOPS vault."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SECRET_BIN = REPO_ROOT / "scripts" / "secret"

SAMPLE = {
    "network": {"domain": "homelab.example", "gateway_ip": "192.0.2.1"},
    "hosts": {"boron": {"lan_ip": "192.0.2.10"}, "chlorine": {"lan_ip": "192.0.2.20"}},
    "media": {"radarr_api_key": "dummy-radarr-key"},
    "flags": {"enabled": True, "count": 42},
}


class SecretCLITest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-secret-")
        self.tmp = Path(self._tmp.name)
        self.key_file = self.tmp / "keys.txt"
        self.vault = self.tmp / "secrets.sops.yaml"

        subprocess.run(["age-keygen", "-o", str(self.key_file)], check=True, capture_output=True)
        os.chmod(self.key_file, 0o600)
        pub = subprocess.run(
            ["age-keygen", "-y", str(self.key_file)], check=True, capture_output=True, text=True
        ).stdout.strip()

        (self.tmp / ".sops.yaml").write_text(
            f"creation_rules:\n  - path_regex: secrets\\.sops\\.yaml$\n    age: >-\n      {pub}\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                "sops", "--config", str(self.tmp / ".sops.yaml"), "--encrypt",
                "--input-type", "yaml", "--output-type", "yaml",
                "--filename-override", str(self.vault), "/dev/stdin",
            ],
            input=yaml.safe_dump(SAMPLE, sort_keys=False),
            capture_output=True,
            text=True,
            cwd=str(self.tmp),
            env={**os.environ, "SOPS_DISABLE_VERSION_CHECK": "true"},
            check=True,
        )
        self.vault.write_text(proc.stdout, encoding="utf-8")
        os.chmod(self.vault, 0o644)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_cli(self, *args: str, stdin: str | None = None, key_file: Path | None = None) -> subprocess.CompletedProcess:
        env = {**os.environ, "SOPS_AGE_KEY_FILE": str(key_file or self.key_file)}
        return subprocess.run(
            [str(SECRET_BIN), "--vault", str(self.vault), *args],
            input=stdin,
            capture_output=True,
            text=True,
            env=env,
        )

    def test_keys_lists_paths_without_decrypting(self) -> None:
        res = self.run_cli("keys", key_file=self.tmp / "nonexistent.txt")
        self.assertEqual(res.returncode, 0, res.stderr)
        keys = res.stdout.strip().splitlines()
        self.assertIn("media.radarr_api_key", keys)
        self.assertIn("hosts.boron.lan_ip", keys)
        self.assertNotIn("dummy-radarr-key", res.stdout)
        self.assertFalse(any(k.startswith("sops") for k in keys))

    def test_get_ns_allowlist_and_denial(self) -> None:
        ok = self.run_cli("get-ns", "hosts.boron")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout), {"lan_ip": "192.0.2.10"})

        denied = self.run_cli("get-ns", "media")
        self.assertNotEqual(denied.returncode, 0)
        self.assertEqual(denied.stdout, "")

    def test_exec_injects_env_and_preserves_child_flags(self) -> None:
        res = self.run_cli(
            "exec", "-e", "API_KEY=media.radarr_api_key", "-e", "FLAG=flags.enabled",
            "--", "python3", "-c",
            "import os, sys; assert os.environ['API_KEY']=='dummy-radarr-key'; "
            "assert os.environ['FLAG']=='true'; print(sys.argv[1])",
            "--child-flag",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "--child-flag")

    def test_exec_rejects_non_scalar_and_missing_key(self) -> None:
        self.assertNotEqual(self.run_cli("exec", "-e", "X=hosts.boron", "--", "true").returncode, 0)
        self.assertNotEqual(self.run_cli("exec", "-e", "X=media.missing", "--", "true").returncode, 0)

    def test_set_updates_key_atomically_via_stdin(self) -> None:
        res = self.run_cli("set", "media.radarr_api_key", stdin="rotated-key-123\n")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "")
        self.assertEqual(stat.S_IMODE(self.vault.stat().st_mode), 0o644)
        self.assertNotIn("rotated-key-123", self.vault.read_text(encoding="utf-8"))

        check = self.run_cli(
            "exec", "-e", "K=media.radarr_api_key", "--",
            "python3", "-c", "import os; assert os.environ['K']=='rotated-key-123'",
        )
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_set_creates_nested_key_and_rejects_bad_paths(self) -> None:
        self.assertEqual(self.run_cli("set", "new_ns.token", stdin="abc").returncode, 0)
        self.assertNotEqual(self.run_cli("set", "sops.mac", stdin="abc").returncode, 0)
        self.assertNotEqual(self.run_cli("set", "media.foo_unencrypted", stdin="abc").returncode, 0)
        self.assertNotEqual(self.run_cli("set", "media.radarr_api_key", stdin="").returncode, 0)
        self.assertNotEqual(self.run_cli("set", "media", stdin="overwrite-dict").returncode, 0)


if __name__ == "__main__":
    unittest.main()
