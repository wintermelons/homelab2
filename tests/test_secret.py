#!/usr/bin/env python3
"""Unit tests for scripts/secret using a self-contained disposable age key & SOPS vault."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
SECRET_BIN = REPO_ROOT / "scripts" / "secret"


def load_secret_module():
    loader = importlib.machinery.SourceFileLoader("homelab_secret_cli", str(SECRET_BIN))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


SAMPLE_PLAINTEXT: dict = {
    "ssh": {
        "user": "example-operator",
    },
    "network": {
        "domain": "homelab.example",
        "tailnet_domain": "tailnet.example",
        "lan_subnet": "192.0.2.0/24",
        "gateway_ip": "192.0.2.1",
    },
    "hosts": {
        "boron": {
            "lan_ip": "192.0.2.10",
            "mac": "02:00:00:00:00:10",
            "tailscale_ip": "198.51.100.10",
        },
        "chlorine": {
            "lan_ip": "192.0.2.20",
            "mac": "02:00:00:00:00:20",
        },
    },
    "media": {
        "radarr_api_key": "dummy-radarr-key-value",
        "nzbget_control_pass": "dummy-nzbget-pass-value",
    },
    "frigate": {
        "genai_api_key": "dummy-genai-key-value",
        "rtsp_password": "dummy-rtsp-pass-value",
    },
    "monitoring": {
        "grafana_admin_password": "dummy-grafana-pass-value",
        "discord_alerts_webhook": "https://webhook.example/alerts-placeholder",
    },
    "router": {
        "admin_password": "dummy-router-pass-value",
    },
    "cloudflare": {
        "api_token": "dummy-cf-token-value",
        "zone_id": "dummy-zone-id-value",
    },
    "valheim": {
        "server_name": "ExampleValheim",
        "server_pass": "dummy-valheim-pass-value",
    },
    "leak_check": {
        "denylist": [
            "example-private-term-one",
            "example-private-term-two",
        ],
    },
    "edge": {
        "whitespace_str": "   ",
        "empty_list": [],
        "zero_val": 0,
        "bool_false": False,
    },
}


class SecretCLITest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="test-secret-cli-")
        self.tmp = Path(self._tmpdir.name)
        self.key_file = self.tmp / "age-keys.txt"
        self.other_key_file = self.tmp / "other-age-keys.txt"
        self.vault_file = self.tmp / "secrets.sops.yaml"

        # Generate primary disposable age keypair.
        subprocess.run(
            ["age-keygen", "-o", str(self.key_file)],
            capture_output=True,
            text=True,
            check=True,
        )
        os.chmod(self.key_file, 0o600)
        self.pub_key = subprocess.run(
            ["age-keygen", "-y", str(self.key_file)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

        # Generate second unrelated age keypair for wrong-key and ambient-recipient tests.
        subprocess.run(
            ["age-keygen", "-o", str(self.other_key_file)],
            capture_output=True,
            text=True,
            check=True,
        )
        os.chmod(self.other_key_file, 0o600)
        self.other_pub_key = subprocess.run(
            ["age-keygen", "-y", str(self.other_key_file)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

        # Write disposable .sops.yaml in temp dir.
        self.sops_config = self.tmp / ".sops.yaml"
        self.sops_config.write_text(
            f"creation_rules:\n  - path_regex: ^secrets\\.sops\\.yaml$\n    age: {self.pub_key}\n",
            encoding="utf-8",
        )

        self._encrypt_to_file(SAMPLE_PLAINTEXT, self.vault_file)
        os.chmod(self.vault_file, 0o644)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _encrypt_to_file(self, payload: dict, target: Path) -> None:
        plaintext_yaml = yaml.safe_dump(payload, sort_keys=False)
        enc_env = {k: v for k, v in os.environ.items() if not k.startswith("SOPS_")}
        enc_env["SOPS_AGE_KEY_FILE"] = str(self.key_file)
        enc_env["SOPS_DISABLE_VERSION_CHECK"] = "true"
        enc = subprocess.run(
            [
                "sops",
                "--config",
                str(self.sops_config),
                "--encrypt",
                "--input-type",
                "yaml",
                "--output-type",
                "yaml",
                "--filename-override",
                str(self.vault_file),
                "/dev/stdin",
            ],
            input=plaintext_yaml,
            capture_output=True,
            text=True,
            cwd=str(self.tmp),
            env=enc_env,
            check=True,
        )
        target.write_text(enc.stdout, encoding="utf-8")

    def run_secret(
        self,
        args: list[str],
        *,
        stdin_text: str | None = None,
        stdin_bytes: bytes | None = None,
        key_file: Path | None = None,
        use_vault_flag: bool = True,
        vault_path: Path | None = None,
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("HOMELAB_VAULT_FILE", None)
        if key_file is None:
            env["SOPS_AGE_KEY_FILE"] = str(self.key_file)
        else:
            env["SOPS_AGE_KEY_FILE"] = str(key_file)
        if extra_env:
            env.update(extra_env)

        cmd = [str(SECRET_BIN)]
        if use_vault_flag:
            cmd.extend(["--vault", str(vault_path or self.vault_file)])
        cmd.extend(args)

        if stdin_bytes is not None:
            proc = subprocess.run(
                cmd,
                input=stdin_bytes,
                capture_output=True,
                env=env,
                cwd=str(cwd) if cwd else None,
            )
            return subprocess.CompletedProcess(
                proc.args,
                proc.returncode,
                proc.stdout.decode("utf-8", errors="replace"),
                proc.stderr.decode("utf-8", errors="replace"),
            )

        return subprocess.run(
            cmd,
            input=stdin_text,
            capture_output=True,
            text=True,
            env=env,
            cwd=str(cwd) if cwd else None,
        )

    def _create_sops_spy(self) -> tuple[Path, Path]:
        real_sops = shutil.which("sops")
        assert real_sops is not None
        spy_dir = self.tmp / "spy-bin"
        spy_dir.mkdir(exist_ok=True)
        log_file = self.tmp / "sops-spy.jsonl"
        spy_script = spy_dir / "sops"
        spy_script.write_text(
            f"""#!{sys.executable}
import json, os, subprocess, sys
sops_vars = {{k: v for k, v in os.environ.items() if k.startswith("SOPS_")}}
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{
        "argv": sys.argv[1:],
        "cwd": os.getcwd(),
        "sops_env": sops_vars,
    }}) + "\\n")
proc = subprocess.run([{real_sops!r}] + sys.argv[1:])
raise SystemExit(proc.returncode)
""",
            encoding="utf-8",
        )
        os.chmod(spy_script, 0o755)
        return spy_dir, log_file

    def test_executable_bit_is_set(self) -> None:
        mode = stat.S_IMODE(SECRET_BIN.stat().st_mode)
        self.assertTrue(mode & stat.S_IXUSR)
        self.assertEqual(mode, 0o755)

    def test_keys_lists_sorted_leaves_without_decryption_and_excludes_sops(self) -> None:
        missing_key = self.tmp / "does-not-exist-key.txt"
        res = self.run_secret(["keys"], key_file=missing_key)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stderr, "")

        lines = res.stdout.strip().splitlines()
        self.assertEqual(lines, sorted(lines))
        self.assertIn("ssh.user", lines)
        self.assertIn("hosts.boron.lan_ip", lines)
        self.assertIn("hosts.chlorine.mac", lines)
        self.assertIn("leak_check.denylist", lines)
        self.assertIn("cloudflare.api_token", lines)
        self.assertFalse(any(line == "sops" or line.startswith("sops.") for line in lines))
        self.assertNotIn("leak_check.denylist.0", lines)

    def test_exists_hit_miss_empty_and_zero_stdout(self) -> None:
        # Include an encrypted vault with empty_str to verify exists treats "" as empty.
        exists_vault = self.tmp / "exists.sops.yaml"
        exists_payload = dict(SAMPLE_PLAINTEXT)
        exists_payload["edge"] = dict(SAMPLE_PLAINTEXT["edge"], empty_str="")
        self._encrypt_to_file(exists_payload, exists_vault)

        for hit_key in (
            "ssh.user",
            "media.radarr_api_key",
            "leak_check.denylist",
            "edge.zero_val",
            "edge.bool_false",
            "hosts.boron",
        ):
            res = self.run_secret(["exists", hit_key], vault_path=exists_vault)
            self.assertEqual(res.returncode, 0, msg=f"expected hit for {hit_key}: {res.stderr}")
            self.assertEqual(res.stdout, "")
            self.assertEqual(res.stderr, "")

        for miss_key in (
            "media.nonexistent",
            "unknown.branch",
            "edge.empty_str",
            "edge.whitespace_str",
            "edge.empty_list",
        ):
            res = self.run_secret(["exists", miss_key], vault_path=exists_vault)
            self.assertEqual(res.returncode, 1, msg=f"expected miss for {miss_key}: {res.stderr}")
            self.assertEqual(res.stdout, "")
            self.assertEqual(res.stderr, "")

        res_sops = self.run_secret(["exists", "sops.mac"], vault_path=exists_vault)
        self.assertNotEqual(res_sops.returncode, 0)
        self.assertEqual(res_sops.stdout, "")

    def test_get_ns_allowlist_and_refusals(self) -> None:
        expected_allowed = {
            "network": SAMPLE_PLAINTEXT["network"],
            "hosts": SAMPLE_PLAINTEXT["hosts"],
            "hosts.boron": SAMPLE_PLAINTEXT["hosts"]["boron"],
            "hosts.chlorine": SAMPLE_PLAINTEXT["hosts"]["chlorine"],
        }
        for ns, expected_data in expected_allowed.items():
            res = self.run_secret(["get-ns", ns])
            self.assertEqual(res.returncode, 0, msg=f"get-ns {ns} failed: {res.stderr}")
            self.assertEqual(json.loads(res.stdout), expected_data)

        disallowed = [
            "ssh",
            "media",
            "frigate",
            "monitoring",
            "router",
            "cloudflare",
            "valheim",
            "leak_check",
            "sops",
            "",
            ".",
            "*",
            "hosts.*",
            "hosts.",
            "hosts..boron",
            "hosts.boron.lan_ip",
            "hosts/../media",
            "../media",
            "network.domain",
            "ssh.user",
            "unknown_ns",
            "hosts.nonexistent",
            "hosts.boron\n",
            "network\n",
            "NETWORK",
        ]
        sensitive_markers = [
            "example-operator",
            "dummy-radarr-key-value",
            "dummy-genai-key-value",
            "dummy-grafana-pass-value",
            "dummy-router-pass-value",
            "dummy-cf-token-value",
            "dummy-valheim-pass-value",
            "example-private-term-one",
        ]
        for ns in disallowed:
            res = self.run_secret(["get-ns", ns])
            self.assertNotEqual(res.returncode, 0, msg=f"get-ns {ns!r} should have failed")
            self.assertEqual(res.stdout, "", msg=f"get-ns {ns!r} leaked stdout")
            for marker in sensitive_markers:
                self.assertNotIn(marker, res.stdout)
                self.assertNotIn(marker, res.stderr)

        res_ssh = self.run_secret(["get-ns", "ssh"])
        self.assertNotEqual(res_ssh.returncode, 0)
        self.assertIn("allowlist", res_ssh.stderr)

    def test_exec_env_injection_exit_code_and_failures(self) -> None:
        probe = (
            "import json, os, sys; "
            "print(json.dumps({'cf': os.environ['CF_TOK'], 'vh': os.environ['VH_PASS'], 'argv': sys.argv[1:]}))"
        )
        res = self.run_secret(
            [
                "exec",
                "--env",
                "CF_TOK=cloudflare.api_token",
                "--env",
                "VH_PASS=valheim.server_pass",
                "--",
                sys.executable,
                "-c",
                probe,
                "--child-flag",
                "-v",
            ]
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["cf"], "dummy-cf-token-value")
        self.assertEqual(payload["vh"], "dummy-valheim-pass-value")
        self.assertEqual(payload["argv"], ["--child-flag", "-v"])

        # Child non-zero exit code propagation.
        res_exit = self.run_secret(
            [
                "exec",
                "--env",
                "CF_TOK=cloudflare.api_token",
                "--",
                sys.executable,
                "-c",
                "raise SystemExit(42)",
            ]
        )
        self.assertEqual(res_exit.returncode, 42)

        # Missing key fails closed before launching child.
        marker_file = self.tmp / "should-not-exist"
        res_missing = self.run_secret(
            [
                "exec",
                "--env",
                "BAD=cloudflare.does_not_exist",
                "--",
                sys.executable,
                "-c",
                f"open({str(marker_file)!r}, 'w').write('ran')",
            ]
        )
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertEqual(res_missing.stdout, "")
        self.assertFalse(marker_file.exists())

        # Invalid env var name fails closed.
        res_bad_var = self.run_secret(
            ["exec", "--env", "1INVALID=ssh.user", "--", sys.executable, "-c", "print('nope')"]
        )
        self.assertNotEqual(res_bad_var.returncode, 0)
        self.assertEqual(res_bad_var.stdout, "")

        # Dangerous loader/system env vars are rejected (preventing ld.so stderr leaks / hijacking).
        for dangerous_var in (
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PATH",
            "IFS",
            "SOPS_AGE_KEY",
            "SOPS_CONFIG",
            "BASH_ENV",
            "ENV",
            "PYTHONSTARTUP",
            "PYTHONPATH",
        ):
            res_danger = self.run_secret(
                [
                    "exec",
                    "--env",
                    f"{dangerous_var}=media.radarr_api_key",
                    "--",
                    sys.executable,
                    "-c",
                    "print('nope')",
                ]
            )
            self.assertNotEqual(res_danger.returncode, 0, msg=f"{dangerous_var} should be blocked")
            self.assertEqual(res_danger.stdout, "")
            self.assertNotIn("dummy-radarr-key-value", res_danger.stderr)

        # Non-scalar key (mapping / list) fails closed.
        for non_scalar in ("hosts.boron", "leak_check.denylist"):
            res_ns = self.run_secret(
                ["exec", "--env", f"VAL={non_scalar}", "--", sys.executable, "-c", "print('nope')"]
            )
            self.assertNotEqual(res_ns.returncode, 0)
            self.assertEqual(res_ns.stdout, "")

        # Bad ELF / OSError in exec returns clean non-zero without raw traceback.
        bad_exec = self.tmp / "bad-binary"
        bad_exec.write_bytes(b"\x7fELFnot-a-valid-elf")
        os.chmod(bad_exec, 0o755)
        res_bad_elf = self.run_secret(
            ["exec", "--env", "TOK=cloudflare.api_token", "--", str(bad_exec)]
        )
        self.assertNotEqual(res_bad_elf.returncode, 0)
        self.assertNotIn("Traceback", res_bad_elf.stderr)
        self.assertNotIn("dummy-cf-token-value", res_bad_elf.stderr)

    def test_set_from_stdin_in_memory_argv_hygiene_and_preservation(self) -> None:
        spy_dir, log_file = self._create_sops_spy()
        spy_env = {"PATH": f"{spy_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

        os.chmod(self.vault_file, 0o640)
        new_secret = "rotated:valheim-pass$01234#special"

        res = self.run_secret(
            ["set", "valheim.server_pass"],
            stdin_text=new_secret + "\n",
            extra_env=spy_env,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout, "")

        # Permissions preserved and no leftover temp files.
        self.assertEqual(stat.S_IMODE(self.vault_file.stat().st_mode), 0o640)
        leftover_tmps = [p for p in self.tmp.iterdir() if ".tmp." in p.name]
        self.assertEqual(leftover_tmps, [])

        # Ciphertext on disk, zero plaintext leakage.
        disk_text = self.vault_file.read_text(encoding="utf-8")
        self.assertIn("ENC[", disk_text)
        self.assertNotIn(new_secret, disk_text)

        # Round-trip decrypt returns new value and preserves unrelated keys.
        self.assertEqual(self.run_secret(["get", "valheim.server_pass"]).stdout, new_secret + "\n")
        self.assertEqual(
            self.run_secret(["get", "media.radarr_api_key"]).stdout,
            "dummy-radarr-key-value\n",
        )
        self.assertEqual(self.run_secret(["get", "ssh.user"]).stdout, "example-operator\n")

        # Verify spy sops invocations: never --set, never secret in argv, --config & types pinned.
        calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
        encrypt_calls = [c for c in calls if "--encrypt" in c["argv"]]
        self.assertEqual(len(encrypt_calls), 1)
        enc_call = encrypt_calls[0]
        self.assertIn("--config", enc_call["argv"])
        self.assertIn(str(self.sops_config), enc_call["argv"])
        self.assertIn("--input-type", enc_call["argv"])
        self.assertIn("--output-type", enc_call["argv"])
        self.assertIn("--filename-override", enc_call["argv"])
        self.assertIn("/dev/stdin", enc_call["argv"])
        for call in calls:
            self.assertNotIn("--set", call["argv"])
            self.assertEqual(
                call["sops_env"],
                {
                    "SOPS_AGE_KEY_FILE": str(self.key_file),
                    "SOPS_DISABLE_VERSION_CHECK": "true",
                },
            )
            for arg in call["argv"]:
                self.assertNotIn(new_secret, arg)

        # Create intermediate dicts on a new nested path.
        res_nested = self.run_secret(["set", "brand_new.deep.key"], stdin_text="nested-val\n")
        self.assertEqual(res_nested.returncode, 0, msg=res_nested.stderr)
        self.assertEqual(self.run_secret(["get", "brand_new.deep.key"]).stdout, "nested-val\n")

        # Preserve YAML-special scalar strings ('true', '0123', 'null') as strings.
        for key_name, special_val in (("bool_str", "true"), ("octal_str", "0123"), ("null_str", "null")):
            r_sp = self.run_secret(["set", f"valheim.{key_name}"], stdin_text=special_val + "\n")
            self.assertEqual(r_sp.returncode, 0, msg=r_sp.stderr)
            self.assertEqual(self.run_secret(["get", f"valheim.{key_name}"]).stdout, special_val + "\n")

        # Support --raw preserving trailing newline.
        res_raw = self.run_secret(["set", "--raw", "valheim.raw_note"], stdin_text="line1\nline2\n")
        self.assertEqual(res_raw.returncode, 0, msg=res_raw.stderr)
        self.assertEqual(self.run_secret(["get", "valheim.raw_note"]).stdout, "line1\nline2\n\n")

        # Support --json for updating lists cleanly (e.g. leak_check.denylist).
        new_list = ["alpha-term", "beta-term", "gamma-term"]
        res_json = self.run_secret(
            ["set", "--json", "leak_check.denylist"],
            stdin_text=json.dumps(new_list) + "\n",
        )
        self.assertEqual(res_json.returncode, 0, msg=res_json.stderr)
        self.assertEqual(json.loads(self.run_secret(["get", "leak_check.denylist"]).stdout), new_list)

        # Refuse value passed in argv, empty stdin, sops.*, scalar parent traversal, and mapping overwrite.
        res_argv = self.run_secret(["set", "valheim.server_pass", "forbidden-argv-val"], stdin_text="x\n")
        self.assertNotEqual(res_argv.returncode, 0)

        res_empty = self.run_secret(["set", "valheim.server_pass"], stdin_text="")
        self.assertNotEqual(res_empty.returncode, 0)

        res_empty_nl = self.run_secret(["set", "valheim.server_pass"], stdin_text="\n")
        self.assertNotEqual(res_empty_nl.returncode, 0)

        res_sops = self.run_secret(["set", "sops.mac"], stdin_text="tamper\n")
        self.assertNotEqual(res_sops.returncode, 0)

        res_scalar_parent = self.run_secret(["set", "ssh.user.child"], stdin_text="nope\n")
        self.assertNotEqual(res_scalar_parent.returncode, 0)

        res_wipe_map = self.run_secret(["set", "hosts"], stdin_text="oops\n")
        self.assertNotEqual(res_wipe_map.returncode, 0)
        self.assertEqual(
            self.run_secret(["get", "hosts.boron.lan_ip"]).stdout,
            "192.0.2.10\n",
        )

    def test_set_blocks_unencrypted_suffix_and_plaintext_leaves(self) -> None:
        original_ciphertext = self.vault_file.read_text(encoding="utf-8")

        # Direct _unencrypted key suffix must be rejected by dot-path validation.
        res_suffix = self.run_secret(
            ["set", "media.foo_unencrypted"],
            stdin_text="should-never-write-plaintext\n",
        )
        self.assertNotEqual(res_suffix.returncode, 0)
        self.assertEqual(res_suffix.stdout, "")
        self.assertIn("_unencrypted", res_suffix.stderr)
        self.assertEqual(self.vault_file.read_text(encoding="utf-8"), original_ciphertext)

        # Even if a misconfigured .sops.yaml (e.g. unencrypted_regex) produces a plaintext leaf,
        # full-tree ciphertext verification must abort before touching the vault.
        self.sops_config.write_text(
            f"creation_rules:\n"
            f"  - path_regex: ^secrets\\.sops\\.yaml$\n"
            f"    unencrypted_regex: ^sneaky_plain$\n"
            f"    age: {self.pub_key}\n",
            encoding="utf-8",
        )
        res_plain = self.run_secret(
            ["set", "media.sneaky_plain"],
            stdin_text="plaintext-must-be-rejected\n",
        )
        self.assertNotEqual(res_plain.returncode, 0)
        self.assertEqual(res_plain.stdout, "")
        self.assertIn("unencrypted", res_plain.stderr.lower())
        self.assertEqual(self.vault_file.read_text(encoding="utf-8"), original_ciphertext)
        self.assertEqual([p for p in self.tmp.iterdir() if ".tmp." in p.name], [])

    def test_ambient_sops_env_vars_cannot_override_config_or_recipients(self) -> None:
        evil_config = self.tmp / "evil.sops.yaml"
        evil_config.write_text(
            f"creation_rules:\n  - path_regex: ^secrets\\.sops\\.yaml$\n    age: {self.other_pub_key}\n",
            encoding="utf-8",
        )
        other_secret_key_line = [
            line.strip()
            for line in self.other_key_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ][0]

        spy_dir, log_file = self._create_sops_spy()
        ambient = {
            "PATH": f"{spy_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "SOPS_AGE_RECIPIENTS": f"{self.pub_key},{self.other_pub_key}",
            "SOPS_CONFIG": str(evil_config),
            "SOPS_AGE_KEY": other_secret_key_line,
            "SOPS_UNENCRYPTED_SUFFIX": "_bypass",
        }

        res = self.run_secret(
            ["set", "valheim.server_pass"],
            stdin_text="ambient-immune-pass\n",
            extra_env=ambient,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Vault must remain encrypted ONLY to the single recipient from .sops.yaml.
        on_disk = yaml.safe_load(self.vault_file.read_text(encoding="utf-8"))
        recipients = [entry["recipient"] for entry in on_disk["sops"]["age"]]
        self.assertEqual(recipients, [self.pub_key])
        self.assertNotIn(self.other_pub_key, recipients)

        # Confirm spy saw ONLY SOPS_AGE_KEY_FILE and SOPS_DISABLE_VERSION_CHECK.
        calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
        for call in calls:
            self.assertEqual(
                set(call["sops_env"].keys()),
                {"SOPS_AGE_KEY_FILE", "SOPS_DISABLE_VERSION_CHECK"},
            )

        # Missing .sops.yaml alongside vault must fail closed on set.
        self.sops_config.unlink()
        res_no_cfg = self.run_secret(["set", "valheim.server_pass"], stdin_text="blocked\n")
        self.assertNotEqual(res_no_cfg.returncode, 0)
        self.assertEqual(res_no_cfg.stdout, "")

    def test_non_utf8_vault_and_stdin_fail_closed_without_traceback(self) -> None:
        bad_vault = self.tmp / "bad-utf8.sops.yaml"
        bad_vault.write_bytes(b"\xff\xfe\x00not-utf8")
        res_keys = self.run_secret(["keys"], vault_path=bad_vault)
        self.assertNotEqual(res_keys.returncode, 0)
        self.assertEqual(res_keys.stdout, "")
        self.assertNotIn("Traceback", res_keys.stderr)

        res_set = self.run_secret(["set", "valheim.server_pass"], stdin_bytes=b"\xff\xfe\x80")
        self.assertNotEqual(res_set.returncode, 0)
        self.assertEqual(res_set.stdout, "")
        self.assertNotIn("Traceback", res_set.stderr)

    def test_decrypt_yaml_error_does_not_leak_plaintext_snippet(self) -> None:
        mod = load_secret_module()
        fake_proc = subprocess.CompletedProcess(
            args=["sops"],
            returncode=0,
            stdout="secret: [unterminated_sensitive_token_xyz\n",
            stderr="",
        )
        with mock.patch.object(mod.subprocess, "run", return_value=fake_proc):
            with self.assertRaises(mod.SecretError) as ctx:
                mod.decrypt_vault(self.vault_file)
        self.assertNotIn("unterminated_sensitive_token_xyz", str(ctx.exception))

    def test_relative_vault_flag_after_subcommand(self) -> None:
        res = self.run_secret(
            ["get", "--vault", "secrets.sops.yaml", "ssh.user"],
            use_vault_flag=False,
            cwd=self.tmp,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout, "example-operator\n")

    def test_get_returns_value_and_fails_closed_on_missing_or_mapping(self) -> None:
        res = self.run_secret(["get", "valheim.server_name"])
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout, "ExampleValheim\n")

        res_list = self.run_secret(["get", "leak_check.denylist"])
        self.assertEqual(res_list.returncode, 0, msg=res_list.stderr)
        self.assertEqual(json.loads(res_list.stdout), SAMPLE_PLAINTEXT["leak_check"]["denylist"])

        res_missing = self.run_secret(["get", "valheim.missing_key"])
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertEqual(res_missing.stdout, "")

        res_map = self.run_secret(["get", "hosts.boron"])
        self.assertNotEqual(res_map.returncode, 0)
        self.assertEqual(res_map.stdout, "")

    def test_fail_closed_on_missing_or_wrong_age_key(self) -> None:
        missing_key = self.tmp / "no-such-key.txt"
        original_ciphertext = self.vault_file.read_text(encoding="utf-8")

        for bad_key in (missing_key, self.other_key_file):
            for args, stdin_text in (
                (["exists", "ssh.user"], None),
                (["get-ns", "network"], None),
                (["get", "ssh.user"], None),
                (["exec", "--env", "U=ssh.user", "--", sys.executable, "-c", "print('no')"], None),
                (["set", "valheim.server_pass"], "should-not-write\n"),
            ):
                res = self.run_secret(args, stdin_text=stdin_text, key_file=bad_key)
                self.assertNotEqual(res.returncode, 0, msg=f"{args} unexpectedly passed with {bad_key}")
                self.assertEqual(res.stdout, "", msg=f"{args} produced stdout with {bad_key}")

        # Vault must remain completely unmodified.
        self.assertEqual(self.vault_file.read_text(encoding="utf-8"), original_ciphertext)
        self.assertEqual([p for p in self.tmp.iterdir() if ".tmp." in p.name], [])

    def test_homelab_vault_file_env_override(self) -> None:
        res = self.run_secret(
            ["get", "ssh.user"],
            use_vault_flag=False,
            extra_env={"HOMELAB_VAULT_FILE": str(self.vault_file)},
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout, "example-operator\n")

    def test_refuses_to_run_as_root(self) -> None:
        mod = load_secret_module()
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with mock.patch("os.geteuid", return_value=0), redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = mod.main(["--vault", str(self.vault_file), "keys"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertIn("root", err_buf.getvalue().lower())

    def test_edit_invokes_sops_with_pinned_env(self) -> None:
        spy_dir = self.tmp / "edit-spy-bin"
        spy_dir.mkdir()
        log_file = self.tmp / "edit-spy.json"
        spy_script = spy_dir / "sops"
        spy_script.write_text(
            f"""#!{sys.executable}
import json, os, sys
with open({str(log_file)!r}, "w", encoding="utf-8") as fh:
    json.dump({{
        "argv": sys.argv[1:],
        "SOPS_AGE_KEY_FILE": os.environ.get("SOPS_AGE_KEY_FILE"),
        "SOPS_DISABLE_VERSION_CHECK": os.environ.get("SOPS_DISABLE_VERSION_CHECK"),
    }}, fh)
raise SystemExit(0)
""",
            encoding="utf-8",
        )
        os.chmod(spy_script, 0o755)

        res = self.run_secret(
            ["edit"],
            extra_env={"PATH": f"{spy_dir}{os.pathsep}{os.environ.get('PATH', '')}"},
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        recorded = json.loads(log_file.read_text(encoding="utf-8"))
        self.assertEqual(recorded["argv"], [str(self.vault_file.resolve())])
        self.assertEqual(recorded["SOPS_AGE_KEY_FILE"], str(self.key_file))
        self.assertEqual(recorded["SOPS_DISABLE_VERSION_CHECK"], "true")

    def test_default_age_key_file_pinning_when_env_unset(self) -> None:
        fake_home = self.tmp / "fake-home"
        default_key = fake_home / ".config" / "sops" / "age" / "keys.txt"
        default_key.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.key_file, default_key)
        os.chmod(default_key, 0o600)

        spy_dir, log_file = self._create_sops_spy()
        env = os.environ.copy()
        env.pop("SOPS_AGE_KEY_FILE", None)
        env.pop("HOMELAB_VAULT_FILE", None)
        env["HOME"] = str(fake_home)
        env["PATH"] = f"{spy_dir}{os.pathsep}{env.get('PATH', '')}"

        res = subprocess.run(
            [str(SECRET_BIN), "--vault", str(self.vault_file), "get", "ssh.user"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout, "example-operator\n")

        calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["sops_env"]["SOPS_AGE_KEY_FILE"], str(default_key))
        self.assertEqual(calls[0]["sops_env"]["SOPS_DISABLE_VERSION_CHECK"], "true")

    def test_set_refuses_interactive_tty_stdin(self) -> None:
        mod = load_secret_module()
        fake_tty = mock.MagicMock()
        fake_tty.isatty.return_value = True
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", fake_tty),
            redirect_stdout(out_buf),
            redirect_stderr(err_buf),
        ):
            rc = mod.main(["--vault", str(self.vault_file), "set", "valheim.server_pass"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertIn("tty", err_buf.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
