#!/usr/bin/env python3
"""Focused unit & integration tests for the mechanical scripts/check-leaks.py and .githooks/*.

Uses disposable temp age keys, vaults, and git repos (zero production dependency).
Synthetic secrets are assembled dynamically so this file passes check-leaks.py & gitleaks.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK_LEAKS = REPO_ROOT / "scripts" / "check-leaks.py"
HOOKS_DIR = REPO_ROOT / ".githooks"

SYNTH_OWNER_FULL = "Alex Public"
SYNTH_OWNER_EMAIL = "99999+synthpublicslug@users.noreply.github.com"
SYNTH_PARTNER = "qu" + "entinpartner"
SYNTH_CITY = "ver" + "montville"

SYNTH_DOMAIN = "synthpriv" + ".example"
SYNTH_LAN_IP = ".".join(["192", "168", "77", "10"])
SYNTH_MAC_COLON = ":".join(["aa", "bb", "cc", "dd", "ee", "ff"])
SYNTH_MAC_HYPHEN = "-".join(["AA", "BB", "CC", "DD", "EE", "FF"])
SYNTH_GRAFANA_PASS = "Gr4f!n@_P@ss/With+Chars"
SYNTH_NZB_PASS = "Nzb$Up3r!S3cr3t#99"


def _base_vault_data() -> dict:
    return {
        "network": {"domain": SYNTH_DOMAIN},
        "hosts": {"node1": {"lan_ip": SYNTH_LAN_IP, "mac": SYNTH_MAC_COLON}},
        "monitoring": {
            "grafana_admin_password": SYNTH_GRAFANA_PASS,
        },
        "media": {"nzbget_control_pass": SYNTH_NZB_PASS},
        "leak_check": {"denylist": [SYNTH_PARTNER, SYNTH_CITY]},
    }


class LeakGuardSandbox:
    """Disposable git repo + age key + encrypted SOPS vault."""

    def __init__(self, vault_data: dict | None = None, *, with_hooks: bool = False) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-check-leaks-")
        try:
            self.root = Path(self._tmp.name)
            self.repo = self.root / "repo"
            self.repo.mkdir()
            self.key_file = self.root / "age-keys.txt"
            self.vault_path = self.repo / "secrets.sops.yaml"

            subprocess.run(
                ["age-keygen", "-o", str(self.key_file)],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            os.chmod(self.key_file, 0o600)
            self.pub_key = subprocess.check_output(
                ["age-keygen", "-y", str(self.key_file)], text=True
            ).strip()

            self.env = {**os.environ, "SOPS_AGE_KEY_FILE": str(self.key_file), "SOPS_DISABLE_VERSION_CHECK": "true"}
            self.env.pop("SOPS_AGE_KEY", None)

            self.git("init", "-b", "main")
            self.git("config", "user.name", SYNTH_OWNER_FULL)
            self.git("config", "user.email", SYNTH_OWNER_EMAIL)
            self.git("config", "commit.gpgsign", "false")

            (self.repo / ".sops.yaml").write_text(
                f"creation_rules:\n  - path_regex: ^secrets\\.sops\\.yaml$\n    age: {self.pub_key}\n",
                encoding="utf-8",
            )
            self.write_encrypted_vault(vault_data if vault_data is not None else _base_vault_data())
            (self.repo / "LICENSE").write_text(
                f"MIT License\n\nCopyright (c) 2026 {SYNTH_OWNER_FULL}\n\nPermission is hereby granted.\n",
                encoding="utf-8",
            )
            (self.repo / "README.md").write_text("# Public Homelab Repo\n", encoding="utf-8")

            if with_hooks:
                scripts_dir = self.repo / "scripts"
                scripts_dir.mkdir(exist_ok=True)
                shutil.copy2(CHECK_LEAKS, scripts_dir / "check-leaks.py")
                os.chmod(scripts_dir / "check-leaks.py", 0o755)
                hooks_dst = self.repo / ".githooks"
                hooks_dst.mkdir(exist_ok=True)
                for name in ("commit-msg", "pre-commit", "pre-push"):
                    shutil.copy2(HOOKS_DIR / name, hooks_dst / name)
                    os.chmod(hooks_dst / name, 0o755)
                self.git("config", "core.hooksPath", ".githooks")
        except Exception:
            self._tmp.cleanup()
            raise

    def cleanup(self) -> None:
        self._tmp.cleanup()

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            capture_output=True, text=True, check=check, env=self.env,
        )

    def write_encrypted_vault(self, data: dict) -> None:
        plain = yaml.safe_dump(data, sort_keys=False)
        proc = subprocess.run(
            ["sops", "--config", "/dev/null", "--encrypt", "--age", self.pub_key,
             "--input-type", "yaml", "--output-type", "yaml", "/dev/stdin"],
            input=plain, capture_output=True, text=True, env=self.env, check=True,
        )
        self.vault_path.write_text(proc.stdout, encoding="utf-8")

    def run_scanner(
        self, *args: str, env_override: dict | None = None, script_path: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **(env_override or {})}
        cmd = [sys.executable, str(script_path or CHECK_LEAKS), "--repo", str(self.repo), *args]
        return subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)


class TestCheckLeaksVaultAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = LeakGuardSandbox()

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_clean_repo_and_all_alias_pass(self) -> None:
        self.assertEqual(self.sb.run_scanner().returncode, 0)
        self.assertEqual(self.sb.run_scanner("--all").returncode, 0)

    def test_plaintext_scalar_and_list_item_fail_closed(self) -> None:
        raw = self.sb.vault_path.read_text(encoding="utf-8")
        self.sb.vault_path.write_text(raw.replace("network:\n", "network:\n    leaked: plaintext_val\n", 1), encoding="utf-8")
        p1 = self.sb.run_scanner()
        self.assertEqual(p1.returncode, 2)
        self.assertNotIn("plaintext_val", p1.stdout + p1.stderr)

        self.sb.vault_path.write_text(raw.replace("denylist:\n", "denylist:\n        - raw_item\n", 1), encoding="utf-8")
        p2 = self.sb.run_scanner()
        self.assertEqual(p2.returncode, 2)
        self.assertNotIn("raw_item", p2.stdout + p2.stderr)

    def test_comments_anchors_tags_and_symlink_vault_fail_closed(self) -> None:
        raw = self.sb.vault_path.read_text(encoding="utf-8")

        # Full-line & inline YAML comments
        self.sb.vault_path.write_text("# comment\n" + raw, encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)
        lines = raw.splitlines()
        lines[1] = lines[1] + " # inline"
        self.sb.vault_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)

        # YAML anchor & explicit tag
        self.sb.vault_path.write_text(raw.replace("domain: ENC[", "domain: &anc ENC[", 1), encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)
        self.sb.vault_path.write_text(raw.replace("domain: ENC[", "domain: !tag ENC[", 1), encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)

        # Symlinked repo vault & symlinked --vault arg
        sym_ext = self.sb.root / "sym.sops.yaml"
        sym_ext.symlink_to(self.sb.vault_path)
        self.assertEqual(self.sb.run_scanner("--vault", str(sym_ext)).returncode, 2)
        self.sb.vault_path.unlink()
        self.sb.vault_path.symlink_to("README.md")
        self.assertEqual(self.sb.run_scanner().returncode, 2)

    def test_sops_metadata_smuggling_vault_key_names_and_malformed_yaml_zero_echo(self) -> None:
        raw = self.sb.vault_path.read_text(encoding="utf-8")

        # Extra key inside sops: or sops.age[*] -> fail closed (exit 2)
        self.sb.vault_path.write_text(raw.replace("sops:\n", f"sops:\n    leaked: {SYNTH_DOMAIN}\n", 1), encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)
        self.sb.vault_path.write_text(raw.replace("recipient: ", f"note: {SYNTH_DOMAIN}\n          recipient: ", 1), encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)

        # Malformed YAML -> exit 2 with ZERO secret echo on stderr
        self.sb.vault_path.write_text(f"user: [unclosed_{SYNTH_GRAFANA_PASS}\n", encoding="utf-8")
        p_bad = self.sb.run_scanner()
        self.assertEqual(p_bad.returncode, 2)
        self.assertNotIn(SYNTH_GRAFANA_PASS, p_bad.stdout + p_bad.stderr)

        # Secret smuggled in a plaintext vault key name -> blocked (exit 1, zero echo)
        data = _base_vault_data()
        data["hosts"][SYNTH_DOMAIN] = {"lan_ip": SYNTH_LAN_IP}
        self.sb.write_encrypted_vault(data)
        p_key = self.sb.run_scanner()
        self.assertEqual(p_key.returncode, 1)
        self.assertNotIn(SYNTH_DOMAIN, p_key.stdout + p_key.stderr)

    def test_bad_mac_and_missing_or_wrong_age_key_fail_closed(self) -> None:
        raw = self.sb.vault_path.read_text(encoding="utf-8")
        idx = raw.index("mac: ENC[AES256_GCM,data:") + len("mac: ENC[AES256_GCM,data:")
        tampered = raw[:idx] + ("B" if raw[idx] == "A" else "A") + raw[idx + 1 :]
        self.sb.vault_path.write_text(tampered, encoding="utf-8")
        self.assertEqual(self.sb.run_scanner().returncode, 2)

        self.sb.vault_path.write_text(raw, encoding="utf-8")
        p_miss = self.sb.run_scanner(env_override={"SOPS_AGE_KEY_FILE": str(self.sb.root / "missing.txt")})
        self.assertEqual(p_miss.returncode, 2)

        wrong = self.sb.root / "wrong.txt"
        subprocess.run(["age-keygen", "-o", str(wrong)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p_wrong = self.sb.run_scanner(env_override={"SOPS_AGE_KEY_FILE": str(wrong)})
        self.assertEqual(p_wrong.returncode, 2)


class TestCheckLeaksMechanicalMatching(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = LeakGuardSandbox(with_hooks=True)

    def tearDown(self) -> None:
        self.sb.cleanup()

    def _assert_blocked_no_echo(self, content: str, tokens: list[str], filename: str = "leak.txt") -> str:
        target = self.sb.repo / filename
        target.write_text(content, encoding="utf-8")
        try:
            proc = self.sb.run_scanner()
            self.assertEqual(proc.returncode, 1, f"Expected exit 1 for {filename}: {proc.stdout}{proc.stderr}")
            combined = proc.stdout + proc.stderr
            for tok in tokens:
                self.assertNotIn(tok, combined, "Matched secret was echoed in scanner output!")
            return combined
        finally:
            if target.exists():
                target.unlink()

    def test_exact_case_insensitive_mac_percent_encoded_and_denylist(self) -> None:
        self._assert_blocked_no_echo(f"host: https://app.{SYNTH_DOMAIN.upper()}\n", [SYNTH_DOMAIN, SYNTH_DOMAIN.upper()])
        self._assert_blocked_no_echo(f"ip: {SYNTH_LAN_IP}.\n", [SYNTH_LAN_IP])
        self._assert_blocked_no_echo(f"mac: {SYNTH_MAC_COLON.upper()}\n", [SYNTH_MAC_COLON.upper()])
        self._assert_blocked_no_echo(f"mac: {SYNTH_MAC_HYPHEN.lower()}\n", [SYNTH_MAC_HYPHEN.lower()])

        pct = urllib.parse.quote(SYNTH_GRAFANA_PASS, safe="")
        self._assert_blocked_no_echo(f"url: https://example.invalid/?p={pct}\n", [pct, SYNTH_GRAFANA_PASS])
        partial = SYNTH_GRAFANA_PASS.replace("@", "%40")
        self._assert_blocked_no_echo(f"rtsp://cam:{partial}@host/stream\n", [partial, SYNTH_GRAFANA_PASS])

        self._assert_blocked_no_echo(f"partner: {SYNTH_PARTNER}\n", [SYNTH_PARTNER])
        self._assert_blocked_no_echo(f"city: {SYNTH_CITY}\n", [SYNTH_CITY])

    def test_filename_match_redacted_and_self_scan(self) -> None:
        out = self._assert_blocked_no_echo("clean body\n", [SYNTH_DOMAIN], filename=f"notes_{SYNTH_DOMAIN}.md")
        self.assertIn("<REDACTED_PATH>", out)

        script_copy = self.sb.repo / "scripts" / "check-leaks.py"
        orig = script_copy.read_text(encoding="utf-8")
        script_copy.write_text(orig + f"\n# leaked {SYNTH_PARTNER}\n", encoding="utf-8")
        proc = self.sb.run_scanner(script_path=script_copy)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scripts/check-leaks.py", proc.stderr)
        self.assertNotIn(SYNTH_PARTNER, proc.stdout + proc.stderr)

    def test_license_is_scanned_and_file_mode(self) -> None:
        # LICENSE with public owner name passes, and LICENSE itself is scanned (zero file skips!)
        self.assertEqual(self.sb.run_scanner().returncode, 0)
        lic = self.sb.repo / "LICENSE"
        orig_lic = lic.read_text(encoding="utf-8")
        lic.write_text(orig_lic + f"\nLeaked {SYNTH_PARTNER}\n", encoding="utf-8")
        p_lic = self.sb.run_scanner()
        self.assertEqual(p_lic.returncode, 1)
        self.assertIn("LICENSE", p_lic.stderr)
        self.assertNotIn(SYNTH_PARTNER, p_lic.stdout + p_lic.stderr)
        lic.write_text(orig_lic, encoding="utf-8")

        # --file mode catches secret in commit message file without echoing it
        msg = self.sb.root / "COMMIT_EDITMSG"
        msg.write_text(f"Configure {SYNTH_DOMAIN}\n", encoding="utf-8")
        p_msg = self.sb.run_scanner("--file", str(msg))
        self.assertEqual(p_msg.returncode, 1)
        self.assertNotIn(SYNTH_DOMAIN, p_msg.stdout + p_msg.stderr)
        msg.write_text("Clean commit message\n", encoding="utf-8")
        self.assertEqual(self.sb.run_scanner("--file", str(msg)).returncode, 0)


class TestRealGitHooksEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.sb = LeakGuardSandbox(with_hooks=True)
        self.remote_bare = self.sb.root / "remote.git"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(self.remote_bare)], check=True, capture_output=True)
        self.sb.git("remote", "add", "origin", str(self.remote_bare))

    def tearDown(self) -> None:
        self.sb.cleanup()

    def test_commit_msg_pre_commit_and_pre_push_hooks(self) -> None:
        # 1. Clean commit & initial push succeed
        self.sb.git("add", ".")
        c_ok = self.sb.git("commit", "-m", "Initial clean commit", check=False)
        self.assertEqual(c_ok.returncode, 0, c_ok.stdout + c_ok.stderr)
        p_ok = self.sb.git("push", "-u", "origin", "main", check=False)
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

        # 2. Planted vault secret in file -> blocked by real pre-commit hook
        cfg = self.sb.repo / "config.yaml"
        cfg.write_text(f"domain: {SYNTH_DOMAIN}\n", encoding="utf-8")
        self.sb.git("add", "config.yaml")
        c_bad = self.sb.git("commit", "-m", "Add config", check=False)
        self.assertNotEqual(c_bad.returncode, 0)
        self.assertNotIn(SYNTH_DOMAIN, c_bad.stdout + c_bad.stderr)

        # 3. Clean file + secret in commit message -> blocked by real commit-msg hook
        cfg.write_text("domain: ${DOMAIN}\n", encoding="utf-8")
        self.sb.git("add", "config.yaml")
        c_bad_msg = self.sb.git("commit", "-m", f"Configure {SYNTH_DOMAIN}", check=False)
        self.assertNotEqual(c_bad_msg.returncode, 0)
        self.assertNotIn(SYNTH_DOMAIN, c_bad_msg.stdout + c_bad_msg.stderr)

        # 4. Clean commit & push succeed
        self.assertEqual(self.sb.git("commit", "-m", "Add parameterized config", check=False).returncode, 0)
        self.assertEqual(self.sb.git("push", "origin", "main", check=False).returncode, 0)

        # 5. Generic token (Google API key) committed with --no-verify -> blocked by gitleaks in pre-push
        gkey = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
        cfg.write_text(f"google_api_key: {gkey}\n", encoding="utf-8")
        self.sb.git("add", "config.yaml")
        self.sb.git("commit", "--no-verify", "-m", "Temp debug key")
        cfg.write_text("google_api_key: ${GENAI_KEY}\n", encoding="utf-8")
        self.sb.git("add", "config.yaml")
        self.sb.git("commit", "--no-verify", "-m", "Remove debug key")
        p_blocked = self.sb.git("push", "origin", "main", check=False)
        self.assertNotEqual(p_blocked.returncode, 0, "pre-push gitleaks failed to block leaked history token!")

        # 6. Branch deletion push succeeds cleanly via pre-push
        self.sb.git("checkout", "-b", "temp-branch", "origin/main")
        self.assertEqual(self.sb.git("push", "-u", "origin", "temp-branch", check=False).returncode, 0)
        self.assertEqual(self.sb.git("push", "origin", "--delete", "temp-branch", check=False).returncode, 0)


if __name__ == "__main__":
    unittest.main()
