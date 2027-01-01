#!/usr/bin/env python3
"""Unit tests for scripts/deploy.py and deploy-manifest.yaml.

Uses a self-contained disposable age keypair + SOPS vault + mocked SSH/Docker
command runner, plus real /run/user/$UID tmpfs verification and real PyYAML
!env_var SafeLoader tests. Never touches production keys, vault, or live hosts.
"""

from __future__ import annotations

import base64
import importlib.machinery
import importlib.util
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEPLOY_SCRIPT = REPO_ROOT / "scripts" / "deploy.py"
REAL_MANIFEST = REPO_ROOT / "deploy-manifest.yaml"


def _load_deploy_module() -> Any:
    loader = importlib.machinery.SourceFileLoader("homelab_deploy", str(DEPLOY_SCRIPT))
    spec = importlib.util.spec_from_loader("homelab_deploy", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = mod
    loader.exec_module(mod)
    return mod


deploy = _load_deploy_module()


def _create_disposable_vault(
    base_dir: Path, secrets_data: dict[str, Any]
) -> tuple[Path, Path]:
    """Generate a disposable age keypair, .sops.yaml, and encrypted secrets.sops.yaml."""
    key_file = base_dir / "test-age-key.txt"
    env = os.environ.copy()
    env["SOPS_DISABLE_VERSION_CHECK"] = "true"

    subprocess.run(
        ["age-keygen", "-o", str(key_file)],
        check=True,
        capture_output=True,
        env=env,
    )
    os.chmod(key_file, 0o600)

    pub_res = subprocess.run(
        ["age-keygen", "-y", str(key_file)],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    pub_key = pub_res.stdout.strip()

    sops_cfg = {
        "creation_rules": [
            {
                "path_regex": r"secrets\.sops\.yaml$",
                "age": pub_key,
            }
        ]
    }
    (base_dir / ".sops.yaml").write_text(yaml.safe_dump(sops_cfg), encoding="utf-8")

    vault_path = base_dir / "secrets.sops.yaml"
    plain_yaml = yaml.safe_dump(secrets_data, sort_keys=False)
    enc_res = subprocess.run(
        [
            "sops",
            "--encrypt",
            "--filename-override",
            str(vault_path),
            "/dev/stdin",
        ],
        input=plain_yaml,
        capture_output=True,
        text=True,
        cwd=str(base_dir),
        env=env,
        check=True,
    )
    vault_path.write_text(enc_res.stdout, encoding="utf-8")
    return key_file, vault_path


SAMPLE_SECRETS: dict[str, Any] = {
    "network": {
        "domain": "lab.example.invalid",
        "tailnet_domain": "tailnet.example.invalid",
        "lan_subnet": "198.51.100.0/24",
        "gateway_ip": "198.51.100.1",
    },
    "hosts": {
        "boron": {"lan_ip": "198.51.100.10", "mac": "aa:bb:cc:dd:ee:01"},
        "chlorine": {"lan_ip": "198.51.100.11", "mac": "aa:bb:cc:dd:ee:02"},
        "fluorine": {"lan_ip": "198.51.100.12", "mac": "aa:bb:cc:dd:ee:03"},
        "titanium": {"lan_ip": "198.51.100.13", "mac": "aa:bb:cc:dd:ee:04"},
        "caffeine": {"lan_ip": "198.51.100.14", "mac": "aa:bb:cc:dd:ee:05"},
    },
    "monitoring": {
        "grafana_admin_password": "Grafana!Test#Secret$99",
        "discord_alerts_webhook": "https://example.invalid/hooks/123456789012/SuperSecretTokenXYZ123",
        "healthchecks_watchdog_url": "https://example.invalid/checks/abcd1234-ef56-7890-abcd-ef1234567890",
    },
    "media": {
        "radarr_api_key": "sample-radarr-val",
        "sonarr_api_key": "sample-sonarr-val",
        "nzbget_control_user": "nzbctrl_unique",
        "nzbget_control_pass": "NzbCtrl!Pass#88",
    },
    "valheim": {
        "server_name": "TestValheimRealm",
        "world_name": "TestWorld",
        "server_pass": "Valheim!Secret#42",
    },
    "frigate": {
        "genai_api_key": "sample-genai-val",
        "cam_lan_1_pass": "CamLan1!Secret",
    },
}


class TestTmpfsAndProcessHygiene(unittest.TestCase):
    def test_real_run_user_tmpfs_passes(self) -> None:
        runtime_dir = deploy.default_runtime_dir()
        verified = deploy.verify_tmpfs_mount(runtime_dir, require_uid=os.getuid())
        self.assertEqual(verified, Path(os.path.realpath(runtime_dir)))

    def test_non_tmpfs_path_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_mountinfo = Path(td) / "mountinfo"
            fake_mountinfo.write_text(
                "29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                "55 29 8:2 / /var/tmp rw,relatime shared:2 - ext4 /dev/sda2 rw\n",
                encoding="utf-8",
            )
            with self.assertRaises(deploy.SecurityError):
                deploy.verify_tmpfs_mount("/var/tmp", mountinfo_path=fake_mountinfo)

    def test_var_tmp_real_mountinfo_fails_closed(self) -> None:
        # /var/tmp is disk-backed (ext4/overlay), never tmpfs
        with self.assertRaises(deploy.SecurityError):
            deploy.verify_tmpfs_mount("/var/tmp")

    def test_missing_mountinfo_fails_closed(self) -> None:
        with self.assertRaises(deploy.SecurityError):
            deploy.verify_tmpfs_mount(
                deploy.default_runtime_dir(),
                mountinfo_path="/nonexistent/mountinfo",
            )

    def test_stacked_mount_ext4_over_tmpfs_fails_closed(self) -> None:
        runtime_dir = deploy.default_runtime_dir()
        real_rt = os.path.realpath(runtime_dir)
        with tempfile.TemporaryDirectory() as td:
            # ext4 stacked OVER tmpfs at exact same mountpoint -> must fail closed
            fake_mi = Path(td) / "mountinfo_over"
            fake_mi.write_text(
                f"29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                f"113 29 0:57 / {real_rt} rw,nosuid,nodev - tmpfs tmpfs rw,mode=700\n"
                f"114 113 8:2 / {real_rt} rw,relatime - ext4 /dev/sdb1 rw\n",
                encoding="utf-8",
            )
            with self.assertRaises(deploy.SecurityError):
                deploy.verify_tmpfs_mount(runtime_dir, mountinfo_path=fake_mi)

            # tmpfs stacked OVER ext4 at exact same mountpoint -> must pass
            fake_mi_ok = Path(td) / "mountinfo_ok"
            fake_mi_ok.write_text(
                f"29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                f"113 29 8:2 / {real_rt} rw,relatime - ext4 /dev/sdb1 rw\n"
                f"114 113 0:57 / {real_rt} rw,nosuid,nodev - tmpfs tmpfs rw,mode=700\n",
                encoding="utf-8",
            )
            verified = deploy.verify_tmpfs_mount(runtime_dir, mountinfo_path=fake_mi_ok)
            self.assertEqual(verified, Path(real_rt))

    def test_ensure_local_dir_0755_under_umask_077(self) -> None:
        old_umask = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                os.chmod(root, 0o700)
                nested = root / "monitoring" / "prometheus" / "rules"
                deploy._ensure_local_dir_0755(nested)
                # Existing parent retains its mode; newly created dirs are 0755
                self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
                for created in (
                    root / "monitoring",
                    root / "monitoring" / "prometheus",
                    nested,
                ):
                    self.assertEqual(stat.S_IMODE(created.stat().st_mode), 0o755)
        finally:
            os.umask(old_umask)

    def test_staging_umask_permissions_and_cleanup_on_normal_and_error(self) -> None:
        old_umask = os.umask(0o022)
        try:
            # Normal exit cleanup
            with deploy.TmpfsStaging(install_signal_handlers=False) as stage_dir:
                self.assertTrue(stage_dir.is_dir())
                self.assertEqual(stat.S_IMODE(stage_dir.stat().st_mode), 0o700)
                cur_umask = os.umask(0o077)
                os.umask(cur_umask)
                self.assertEqual(cur_umask, 0o077)

                env_file = stage_dir / "test.env"
                deploy.write_secret_file(env_file, "SECRET=abc\n", mode=0o600)
                self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)
                saved_path = stage_dir
            self.assertFalse(saved_path.exists())

            # Exception exit cleanup
            err_path: Path | None = None
            with self.assertRaises(RuntimeError):
                with deploy.TmpfsStaging(install_signal_handlers=False) as stage_dir2:
                    err_path = stage_dir2
                    deploy.write_secret_file(stage_dir2 / "leak.env", "X=1\n")
                    raise RuntimeError("boom")
            assert err_path is not None
            self.assertFalse(err_path.exists())
        finally:
            os.umask(old_umask)

    def test_exclusive_flock_blocks_concurrent_deploy(self) -> None:
        with deploy.TmpfsStaging(install_signal_handlers=False) as stage_dir:
            lock_file = stage_dir / "test.lock"
            with deploy.DeployLock(lock_file):
                with self.assertRaises(deploy.DeployError):
                    with deploy.DeployLock(lock_file):
                        pass

    def test_refuses_to_run_as_root(self) -> None:
        stderr_buf = io.StringIO()
        with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(
            deploy.sys, "stderr", stderr_buf
        ):
            rc = deploy.main(["--validate"])
        self.assertEqual(rc, 1)
        self.assertIn("must NOT run as root", stderr_buf.getvalue())


class TestSafeYamlLoader(unittest.TestCase):
    def test_env_var_tag_parses_recyclarr_cleanly(self) -> None:
        recyclarr_yaml = """
radarr:
  radarr-main:
    base_url: http://radarr:7878
    api_key: !env_var RADARR_API_KEY
sonarr:
  sonarr-main:
    base_url: http://sonarr:8989
    api_key: !env_var SONARR_API_KEY
"""
        parsed = deploy.load_yaml_safe(recyclarr_yaml)
        self.assertEqual(
            parsed["radarr"]["radarr-main"]["api_key"], "!env_var:RADARR_API_KEY"
        )
        self.assertEqual(
            parsed["sonarr"]["sonarr-main"]["api_key"], "!env_var:SONARR_API_KEY"
        )

    def test_unsafe_python_object_tag_still_blocked(self) -> None:
        evil_yaml = "exploit: !!python/object/apply:os.system ['echo pwned']\n"
        with self.assertRaises(yaml.constructor.ConstructorError):
            deploy.load_yaml_safe(evil_yaml)


class TestRedactionAndDiffs(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.base = Path(cls._td.name)
        cls.key_file, cls.vault_path = _create_disposable_vault(
            cls.base, SAMPLE_SECRETS
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_redactor_masks_raw_encoded_paired_and_mac_variants(self) -> None:
        redactor = deploy.SecretRedactor(SAMPLE_SECRETS)
        pw = SAMPLE_SECRETS["monitoring"]["grafana_admin_password"]
        b64_pw = base64.b64encode(pw.encode()).decode()
        url_pw = urllib.parse.quote(pw, safe="")
        pair_b64 = base64.b64encode(
            f"{SAMPLE_SECRETS['media']['nzbget_control_user']}:{SAMPLE_SECRETS['media']['nzbget_control_pass']}".encode()
        ).decode()
        mac_dash = SAMPLE_SECRETS["hosts"]["boron"]["mac"].replace(":", "-").upper()

        sample = (
            f"raw={pw} url={url_pw} b64={b64_pw} pair={pair_b64} "
            f"mac={mac_dash} token=SuperSecretTokenXYZ123 "
            f"user=admin ip=198.51.100.10"
        )
        redacted = redactor.redact(sample)
        self.assertNotIn(pw, redacted)
        self.assertNotIn(url_pw, redacted)
        self.assertNotIn(b64_pw, redacted)
        self.assertNotIn(pair_b64, redacted)
        self.assertNotIn(mac_dash, redacted)
        self.assertNotIn("SuperSecretTokenXYZ123", redacted)
        self.assertNotIn("198.51.100.10", redacted)
        # Non-unique generic username 'admin' should NOT mangle prose
        self.assertIn("user=admin", redacted)
        self.assertIn("***REDACTED***", redacted)

    def test_check_diff_ignores_mtime_and_redacts_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            live = work / "live"
            repo.mkdir()
            live.mkdir()

            src_cfg = repo / "cfg.txt"
            src_cfg.write_text("setting=1\n", encoding="utf-8")
            live_cfg = live / "cfg.txt"
            live_cfg.write_text("setting=1\n", encoding="utf-8")
            # Change mtime deliberately (simulating BepInEx mtime churn)
            os.utime(live_cfg, (1000000, 1000000))

            live_env = live / ".env"
            live_env.write_text("GRAFANA_ADMIN_PASSWORD=old-value\n", encoding="utf-8")

            manifest = {
                "version": 1,
                "hosts": {
                    "boron": {
                        "transport": "local",
                        "services": {
                            "monitoring": {
                                "order": 10,
                                "type": "files",
                                "env_files": [
                                    {
                                        "dest": str(live_env),
                                        "owner": "user",
                                        "mode": "0600",
                                        "sudo": False,
                                        "on_change": "none",
                                        "vars": {
                                            "GRAFANA_ADMIN_PASSWORD": "${monitoring.grafana_admin_password}"
                                        },
                                    }
                                ],
                                "files": [
                                    {
                                        "src": "cfg.txt",
                                        "dest": str(live_cfg),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    }
                                ],
                            }
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            out = io.StringIO()
            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                out=out,
                err=io.StringIO(),
            )
            rc = deployer.check(host="boron")
            self.assertEqual(rc, 2)
            diff_text = out.getvalue()
            # Unchanged content with altered mtime must NOT appear in diff
            self.assertNotIn("cfg.txt", diff_text)
            # Secret value in .env diff must be redacted
            self.assertNotIn(
                SAMPLE_SECRETS["monitoring"]["grafana_admin_password"], diff_text
            )
            self.assertIn("***REDACTED***", diff_text)

            # Now align .env -> check exits 0
            live_env.write_text(
                deploy.render_env_content(
                    {"GRAFANA_ADMIN_PASSWORD": "${monitoring.grafana_admin_password}"},
                    SAMPLE_SECRETS,
                ),
                encoding="utf-8",
            )
            out2 = io.StringIO()
            deployer.out = out2
            self.assertEqual(deployer.check(host="boron"), 0)
            self.assertIn("Zero drift", out2.getvalue())

    def test_check_preserves_crlf_line_endings_over_ssh_without_false_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            crlf_content = b"## Comment line\r\nKey = Value\n"
            (repo / "mod.cfg").write_bytes(crlf_content)
            manifest = {
                "version": 1,
                "hosts": {
                    "fluorine": {
                        "transport": "ssh",
                        "services": {
                            "valheim": {
                                "order": 10,
                                "type": "files",
                                "files": [
                                    {
                                        "src": "mod.cfg",
                                        "dest": "~/valheim/config/bepinex/mod.cfg",
                                        "owner": "root:root",
                                        "mode": "0644",
                                        "sudo": True,
                                        "on_change": "none",
                                    }
                                ],
                            }
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            def fake_runner(cmd, **kwargs):
                return deploy.CommandResult(
                    returncode=0, stdout=crlf_content.decode("utf-8"), stderr=""
                )

            out = io.StringIO()
            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                runner=fake_runner,
                out=out,
                err=io.StringIO(),
            )
            self.assertEqual(deployer.check(host="fluorine"), 0)
            self.assertIn("Zero drift", out.getvalue())

    def test_env_diff_masks_unvaulted_rotated_and_escaped_secrets_and_empty_new_file(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            live = work / "live"
            repo.mkdir()
            live.mkdir()

            special_secret = "tricky'quote$dollar\\slash"
            secrets = dict(SAMPLE_SECRETS)
            secrets["monitoring"] = dict(SAMPLE_SECRETS["monitoring"])
            secrets["monitoring"]["grafana_admin_password"] = special_secret
            key_file, vault_path = _create_disposable_vault(work, secrets)

            live_env = live / ".env"
            live_env.write_text(
                "KEEP_KEY=OldContextSecretNotInVault999\n"
                "GRAFANA_ADMIN_PASSWORD=RotatedOldLiveSecretXYZ\n",
                encoding="utf-8",
            )
            (repo / "empty.txt").write_text("", encoding="utf-8")
            (repo / "unit.service").write_text(
                "ExecStart=/usr/local/bin/collect.py\n"
                "IP_HINT=198.51.100.10\n",
                encoding="utf-8",
            )
            (live / "unit.service").write_text(
                "ExecStart=/usr/local/bin/old.py\n",
                encoding="utf-8",
            )

            manifest = {
                "version": 1,
                "hosts": {
                    "boron": {
                        "transport": "local",
                        "services": {
                            "monitoring": {
                                "order": 10,
                                "type": "files",
                                "env_files": [
                                    {
                                        "dest": str(live_env),
                                        "owner": "user",
                                        "mode": "0600",
                                        "sudo": False,
                                        "on_change": "none",
                                        "vars": {
                                            "KEEP_KEY": "OldContextSecretNotInVault999",
                                            "GRAFANA_ADMIN_PASSWORD": "${monitoring.grafana_admin_password}",
                                        },
                                    }
                                ],
                                "files": [
                                    {
                                        "src": "empty.txt",
                                        "dest": str(live / "empty.txt"),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                    {
                                        "src": "unit.service",
                                        "dest": str(live / "unit.service"),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                ],
                            }
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            out = io.StringIO()
            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=vault_path,
                age_key_file=key_file,
                out=out,
                err=io.StringIO(),
            )
            rc = deployer.check(host="boron")
            self.assertEqual(rc, 2)
            diff_text = out.getvalue()
            # Neither unvaulted old live secret, context secret, nor escaped new secret may leak
            self.assertNotIn("RotatedOldLiveSecretXYZ", diff_text)
            self.assertNotIn("OldContextSecretNotInVault999", diff_text)
            self.assertNotIn("tricky", diff_text)
            self.assertNotIn("dollar", diff_text)
            self.assertIn("-GRAFANA_ADMIN_PASSWORD=***REDACTED***", diff_text)
            self.assertIn("+GRAFANA_ADMIN_PASSWORD=***REDACTED***", diff_text)
            self.assertIn(" KEEP_KEY=***REDACTED***", diff_text)
            # Missing empty file must still be reported as drift
            self.assertIn("empty.txt", diff_text)
            # Regular non-env file preserves non-secret KEY=VALUE lines while still redacting vault secrets
            self.assertIn("+ExecStart=/usr/local/bin/collect.py", diff_text)
            self.assertIn("-ExecStart=/usr/local/bin/old.py", diff_text)
            self.assertIn("+IP_HINT=***REDACTED***", diff_text)
            self.assertNotIn("198.51.100.10", diff_text)


class TestReloadMatrixOrderingGuardsAndSudo(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.base = Path(cls._td.name)
        cls.key_file, cls.vault_path = _create_disposable_vault(
            cls.base, SAMPLE_SECRETS
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_reload_matrix_force_recreate_no_deps_http_restart_systemd_reboot(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            live = work / "live"
            (repo / "mon").mkdir(parents=True)
            (repo / "sys").mkdir(parents=True)
            live.mkdir()

            (repo / "mon" / "docker-compose.yml").write_text(
                "services:\n  prometheus:\n    image: prom/prometheus:v3.17.0\n",
                encoding="utf-8",
            )
            (repo / "mon" / "prometheus.yml").write_text(
                "global:\n  scrape_interval: 15s\n", encoding="utf-8"
            )
            (repo / "mon" / "blackbox.yml").write_text(
                "modules: {}\n", encoding="utf-8"
            )
            (repo / "sys" / "config.alloy").write_text("// alloy\n", encoding="utf-8")
            (repo / "sys" / "alloy-env.conf").write_text(
                "[Service]\nEnvironmentFile=/etc/alloy/alloy.env\n", encoding="utf-8"
            )
            (repo / "sys" / "modprobe.conf").write_text(
                "options usb-storage quirks=0000:0000:u\n", encoding="utf-8"
            )

            # Live already has matching compose file so only .env + blackbox.yml drift
            (live / "docker-compose.yml").write_text(
                (repo / "mon" / "docker-compose.yml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (live / "prometheus.yml").write_text(
                (repo / "mon" / "prometheus.yml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            manifest = {
                "version": 1,
                "hosts": {
                    "boron": {
                        "transport": "local",
                        "services": {
                            "monitoring": {
                                "order": 10,
                                "type": "compose",
                                "compose_dir": str(live),
                                "compose_file": "mon/docker-compose.yml",
                                "force_recreate_on_env_change": [
                                    "alertmanager",
                                    "prometheus",
                                ],
                                "env_files": [
                                    {
                                        "dest": str(live / ".env"),
                                        "owner": "user",
                                        "mode": "0600",
                                        "sudo": False,
                                        "force_recreate_on_env_change": [
                                            "alertmanager",
                                            "prometheus",
                                        ],
                                        "on_change": {
                                            "action": "compose_up",
                                            "services": [
                                                "prometheus",
                                                "alertmanager",
                                                "grafana",
                                            ],
                                        },
                                        "vars": {
                                            "BORON_IP": "${hosts.boron.lan_ip}",
                                        },
                                    }
                                ],
                                "files": [
                                    {
                                        "src": "mon/docker-compose.yml",
                                        "dest": str(live / "docker-compose.yml"),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": {
                                            "action": "compose_up",
                                            "services": [],
                                        },
                                    },
                                    {
                                        "src": "mon/prometheus.yml",
                                        "dest": str(live / "prometheus.yml"),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": {
                                            "action": "http_reload",
                                            "url": "http://127.0.0.1:9090/-/reload",
                                            "service": "prometheus",
                                        },
                                    },
                                    {
                                        "src": "mon/blackbox.yml",
                                        "dest": str(live / "blackbox.yml"),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": {
                                            "action": "compose_restart",
                                            "services": ["blackbox-exporter"],
                                        },
                                    },
                                ],
                            },
                            "system": {
                                "order": 20,
                                "type": "system",
                                "env_files": [
                                    {
                                        "dest": "/etc/alloy/alloy.env",
                                        "owner": "root:root",
                                        "mode": "0600",
                                        "sudo": True,
                                        "atomic_stdin": True,
                                        "on_change": {
                                            "action": "daemon_reload_and_restart",
                                            "unit": "alloy",
                                        },
                                        "vars": {
                                            "LOKI_URL": "http://${hosts.boron.lan_ip}:3100/loki/api/v1/push",
                                        },
                                    }
                                ],
                                "files": [
                                    {
                                        "src": "sys/config.alloy",
                                        "dest": "/etc/alloy/config.alloy",
                                        "owner": "root:root",
                                        "mode": "0644",
                                        "sudo": True,
                                        "on_change": {
                                            "action": "systemd_reload",
                                            "unit": "alloy",
                                        },
                                    },
                                    {
                                        "src": "sys/modprobe.conf",
                                        "dest": "/etc/modprobe.d/test.conf",
                                        "owner": "root:root",
                                        "mode": "0644",
                                        "sudo": True,
                                        "on_change": {
                                            "action": "manual_reboot_required",
                                            "reason": "Kernel module options changed",
                                        },
                                    },
                                ],
                            },
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            recorded_cmds: list[list[str]] = []
            recorded_http: list[tuple[str, str]] = []

            def fake_runner(
                cmd: list[str],
                *,
                input_bytes: bytes | None = None,
                cwd: Path | None = None,
                env: dict[str, str] | None = None,
            ) -> deploy.CommandResult:
                recorded_cmds.append(cmd)
                # Simulate missing live sudo files (exit 44)
                if len(cmd) >= 4 and cmd[0] == "sudo" and "exit 44" in cmd[3]:
                    return deploy.CommandResult(returncode=44)
                return deploy.CommandResult(returncode=0)

            def fake_http(url: str, method: str, timeout: float) -> tuple[int, str]:
                recorded_http.append((method, url))
                return 200, "ok"

            err_buf = io.StringIO()
            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                runner=fake_runner,
                http_requester=fake_http,
                out=io.StringIO(),
                err=err_buf,
            )
            deployer.apply(host="boron")

            # Verify --force-recreate + --no-deps for alertmanager & prometheus
            self.assertIn(
                [
                    "docker",
                    "compose",
                    "up",
                    "-d",
                    "--remove-orphans",
                    "--no-deps",
                    "--force-recreate",
                    "alertmanager",
                    "prometheus",
                ],
                recorded_cmds,
            )
            # Verify grafana gets --no-deps WITHOUT --force-recreate
            self.assertIn(
                [
                    "docker",
                    "compose",
                    "up",
                    "-d",
                    "--remove-orphans",
                    "--no-deps",
                    "grafana",
                ],
                recorded_cmds,
            )
            # Verify blackbox-exporter gets compose restart
            self.assertIn(
                ["docker", "compose", "restart", "blackbox-exporter"], recorded_cmds
            )
            # Verify daemon-reload + restart alloy supersedes reload alloy
            self.assertIn(["sudo", "-n", "systemctl", "daemon-reload"], recorded_cmds)
            self.assertIn(
                ["sudo", "-n", "systemctl", "restart", "alloy"], recorded_cmds
            )
            self.assertNotIn(
                ["sudo", "-n", "systemctl", "reload", "alloy"], recorded_cmds
            )
            # Verify manual reboot warning emitted
            self.assertIn("Manual reboot required on boron", err_buf.getvalue())

            # Now test prometheus.yml-only change -> triggers HTTP POST reload!
            (live / ".env").write_text(
                deploy.render_env_content(
                    {"BORON_IP": "${hosts.boron.lan_ip}"}, SAMPLE_SECRETS
                ),
                encoding="utf-8",
            )
            (live / "blackbox.yml").write_text("modules: {}\n", encoding="utf-8")
            (live / "prometheus.yml").write_text("global: {}\n", encoding="utf-8")
            recorded_http.clear()
            deployer.apply(host="boron", service="monitoring")
            self.assertIn(("POST", "http://127.0.0.1:9090/-/reload"), recorded_http)

    def test_chlorine_service_ordering_arr_before_monitoring(self) -> None:
        services = {
            "monitoring": {"order": 5, "depends_on": ["arr"], "type": "compose"},
            "jellyfin": {"order": 20, "type": "compose"},
            "arr": {"order": 10, "type": "compose"},
        }
        order = deploy.resolve_service_order("chlorine", services)
        self.assertLess(order.index("arr"), order.index("monitoring"))
        self.assertEqual(order, ["arr", "monitoring", "jellyfin"])

        # Cycle fails closed
        cyclic = {
            "a": {"depends_on": ["b"], "type": "files"},
            "b": {"depends_on": ["a"], "type": "files"},
        }
        with self.assertRaises(deploy.ValidationError):
            deploy.resolve_service_order("chlorine", cyclic)

    def test_valheim_active_player_guard_abort_and_force_override(self) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            repo.mkdir()
            (repo / "docker-compose.yml").write_text(
                "services:\n  valheim:\n    image: mbround18/valheim:sha-0ab6cdcc16dd\n",
                encoding="utf-8",
            )

            manifest = {
                "version": 1,
                "hosts": {
                    "fluorine": {
                        "transport": "ssh",
                        "services": {
                            "valheim": {
                                "order": 10,
                                "type": "compose",
                                "compose_dir": "~/valheim",
                                "compose_file": "docker-compose.yml",
                                "active_player_guard": {
                                    "enabled": True,
                                    "url": "http://${hosts.fluorine.lan_ip}:8080/status.json",
                                    "field": "player_count",
                                    "abort_if_gt": 0,
                                },
                                "files": [
                                    {
                                        "src": "docker-compose.yml",
                                        "dest": "~/valheim/docker-compose.yml",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": {
                                            "action": "compose_up",
                                            "services": ["valheim"],
                                        },
                                    }
                                ],
                            }
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            cmds: list[list[str]] = []

            def fake_runner(
                cmd: list[str],
                *,
                input_bytes: bytes | None = None,
                cwd: Path | None = None,
                env: dict[str, str] | None = None,
            ) -> deploy.CommandResult:
                cmds.append(cmd)
                if cmd[0] == "ssh" and "exit 44" in cmd[-1]:
                    return deploy.CommandResult(returncode=44)
                return deploy.CommandResult(returncode=0)

            def players_online(url: str, method: str, timeout: float) -> tuple[int, str]:
                self.assertEqual(url, "http://198.51.100.12:8080/status.json")
                return 200, json.dumps({"player_count": 3})

            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                runner=fake_runner,
                http_requester=players_online,
                out=io.StringIO(),
                err=io.StringIO(),
            )

            # Aborts BEFORE rsync or compose up when player_count > 0
            with self.assertRaises(deploy.ActivePlayerGuardError):
                deployer.apply(host="fluorine", force=False)
            self.assertFalse(any(c[0] == "rsync" for c in cmds))

            # Proceeds when --force is passed
            summary = deployer.apply(host="fluorine", force=True)
            self.assertIn("fluorine.valheim", summary["applied_services"])
            self.assertTrue(any(c[0] == "rsync" for c in cmds))

            # Proceeds without --force when player_count == 0
            cmds.clear()
            deployer.http_requester = lambda url, method, timeout: (
                200,
                json.dumps({"player_count": 0}),
            )
            summary0 = deployer.apply(host="fluorine", force=False)
            self.assertIn("fluorine.valheim", summary0["applied_services"])

            # Fail closed on missing key, boolean value, non-dict, malformed JSON, HTTP 500, and unreachable URL
            # and verify fluorine IP is ALWAYS redacted in error/warning output!
            bad_responders = [
                lambda u, m, t: (200, json.dumps({})),
                lambda u, m, t: (200, json.dumps({"player_count": False})),
                lambda u, m, t: (200, json.dumps({"player_count": -1})),
                lambda u, m, t: (200, json.dumps([])),
                lambda u, m, t: (200, "not-json{"),
                lambda u, m, t: (500, "server error"),
                lambda u, m, t: (_ for _ in ()).throw(
                    OSError("connection refused to http://198.51.100.12:8080/status.json")
                ),
            ]
            for responder in bad_responders:
                deployer.http_requester = responder
                with self.assertRaises(deploy.ActivePlayerGuardError) as cm:
                    deployer.apply(host="fluorine", force=False)
                self.assertNotIn("198.51.100.12", str(cm.exception))

                # --force overrides cleanly and redacts IP in warning
                warn_buf = io.StringIO()
                deployer.err = warn_buf
                deployer.apply(host="fluorine", force=True)
                self.assertNotIn("198.51.100.12", warn_buf.getvalue())

    def test_http_reload_connection_error_caught_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            live = work / "live"
            repo.mkdir()
            live.mkdir()
            (repo / "prometheus.yml").write_text("global: {}\n", encoding="utf-8")

            manifest = {
                "version": 1,
                "hosts": {
                    "boron": {
                        "transport": "local",
                        "services": {
                            "monitoring": {
                                "order": 10,
                                "type": "files",
                                "files": [
                                    {
                                        "src": "prometheus.yml",
                                        "dest": str(live / "prometheus.yml"),
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": {
                                            "action": "http_reload",
                                            "url": "http://${hosts.boron.lan_ip}:9090/-/reload",
                                            "service": "prometheus",
                                        },
                                    }
                                ],
                            }
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            def fail_http(url: str, method: str, timeout: float) -> tuple[int, str]:
                raise OSError(f"refused connecting to {url}")

            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                runner=lambda cmd, **kw: deploy.CommandResult(returncode=0),
                http_requester=fail_http,
                out=io.StringIO(),
                err=io.StringIO(),
            )
            with self.assertRaises(deploy.DeployError) as cm:
                deployer.apply(host="boron")
            self.assertNotIn("198.51.100.10", str(cm.exception))
            self.assertIn("***REDACTED***", str(cm.exception))

    def test_atomic_alloy_env_stdin_command_and_bepinex_tilde_expansion(self) -> None:
        # Local /etc/alloy/alloy.env exact inner_script check
        local_cmd = deploy.build_atomic_sudo_write_command(
            dest="/etc/alloy/alloy.env",
            owner="root:root",
            mode="0600",
            transport="local",
            host="boron",
        )
        inner = local_cmd[4]
        self.assertIn("umask 077", inner)
        self.assertIn('mktemp "$dir/.${base}.XXXXXX"', inner)
        self.assertNotIn("/tmp", inner)
        self.assertIn('trap \'rm -f "$tmp"\' EXIT;', inner)
        self.assertIn("trap 'exit 143' TERM;", inner)
        self.assertIn("trap 'exit 130' INT;", inner)
        self.assertIn("trap 'exit 129' HUP;", inner)
        self.assertIn('cat > "$tmp"', inner)
        self.assertIn('chown "$owner" "$tmp"', inner)
        self.assertIn('chmod "$mode" "$tmp"', inner)
        self.assertIn('mv -f "$tmp" "$dest"', inner)
        self.assertIn("trap - EXIT HUP INT TERM", inner)

        # Remote /etc/alloy/alloy.env
        cmd = deploy.build_atomic_sudo_write_command(
            dest="/etc/alloy/alloy.env",
            owner="root:root",
            mode="0600",
            transport="ssh",
            host="chlorine",
        )
        self.assertEqual(cmd[:4], ["ssh", "-o", "BatchMode=yes", "chlorine"])
        remote_script = cmd[4]
        self.assertIn("sudo -n", remote_script)
        self.assertIn("umask 077", remote_script)
        self.assertIn('mktemp "$dir/.${base}.XXXXXX"', remote_script)
        self.assertNotIn("/tmp", remote_script)
        self.assertIn("exit 143", remote_script)
        self.assertIn("exit 130", remote_script)
        self.assertIn("exit 129", remote_script)
        self.assertIn('cat > "$tmp"', remote_script)
        self.assertIn('chown "$owner" "$tmp"', remote_script)
        self.assertIn('chmod "$mode" "$tmp"', remote_script)
        self.assertIn('mv -f "$tmp" "$dest"', remote_script)

        # Remote ~/valheim/config/bepinex/BepInEx.cfg expands $HOME BEFORE sudo -n
        bep_cmd = deploy.build_atomic_sudo_write_command(
            dest="~/valheim/config/bepinex/BepInEx.cfg",
            owner="root:root",
            mode="0644",
            transport="ssh",
            host="fluorine",
        )
        bep_script = bep_cmd[4]
        self.assertIn('dest="$HOME"/', bep_script)
        self.assertLess(bep_script.index('"$HOME"'), bep_script.index("sudo -n"))

        # Verify dash (/bin/sh) signal trap exits 143, removes $tmp, and does not overwrite $dest
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            dest = td_path / "target.env"
            dest.write_text("ORIGINAL=1\n", encoding="utf-8")
            marker = td_path / "ready"
            test_sh = (
                'set -eu; '
                'dest="$1"; marker="$2"; '
                'dir=$(dirname "$dest"); base=$(basename "$dest"); '
                'umask 077; '
                'tmp=$(mktemp "$dir/.${base}.XXXXXX"); '
                'trap \'rm -f "$tmp"\' EXIT; '
                'trap \'exit 129\' HUP; '
                'trap \'exit 130\' INT; '
                'trap \'exit 143\' TERM; '
                'printf "%s" "$tmp" > "$marker"; '
                'cat > "$tmp"; '
                'mv -f "$tmp" "$dest"; '
                'trap - EXIT HUP INT TERM'
            )
            proc = subprocess.Popen(
                ["/bin/sh", "-c", test_sh, "_", str(dest), str(marker)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                import time

                deadline = time.monotonic() + 5.0
                while not marker.exists() or not marker.read_text(encoding="utf-8"):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.01)
                tmp_created = Path(marker.read_text(encoding="utf-8"))
                self.assertTrue(tmp_created.exists())
                # Write partial payload, send SIGTERM to /bin/sh, then close stdin (EOF)
                # so dash wakes from cat and processes the pending TERM trap cleanly.
                assert proc.stdin is not None
                proc.stdin.write(b"PARTIAL=broken\n")
                proc.stdin.flush()
                proc.terminate()
                proc.stdin.close()
                rc = proc.wait(timeout=5.0)
                self.assertEqual(rc, 143)
                self.assertFalse(tmp_created.exists())
                self.assertEqual(dest.read_text(encoding="utf-8"), "ORIGINAL=1\n")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_caffeine_interactive_sudo_skips_cleanly_without_hanging(self) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            repo.mkdir()
            (repo / "disable-uas.conf").write_text("options usb-storage\n", encoding="utf-8")
            (repo / "config.yaml").write_text("mqtt:\n  enabled: false\n", encoding="utf-8")

            manifest = {
                "version": 1,
                "hosts": {
                    "caffeine": {
                        "transport": "ssh",
                        "interactive_sudo": True,
                        "services": {
                            "nvr": {
                                "order": 10,
                                "type": "files",
                                "files": [
                                    {
                                        "src": "config.yaml",
                                        "dest": "/mnt/nvr_cache/config/config.yaml",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    }
                                ],
                            },
                            "system": {
                                "order": 50,
                                "type": "system",
                                "files": [
                                    {
                                        "src": "disable-uas.conf",
                                        "dest": "/etc/modprobe.d/disable-uas.conf",
                                        "owner": "root:root",
                                        "mode": "0644",
                                        "sudo": True,
                                        "interactive_sudo": True,
                                        "on_change": {
                                            "action": "manual_reboot_required",
                                            "reason": "Reboot required",
                                        },
                                    }
                                ],
                            },
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            cmds: list[list[str]] = []

            def fake_runner(
                cmd: list[str],
                *,
                input_bytes: bytes | None = None,
                cwd: Path | None = None,
                env: dict[str, str] | None = None,
            ) -> deploy.CommandResult:
                cmds.append(cmd)
                if cmd[0] == "ssh" and "exit 44" in cmd[-1]:
                    return deploy.CommandResult(returncode=44)
                return deploy.CommandResult(returncode=0)

            err_buf = io.StringIO()
            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                runner=fake_runner,
                out=io.StringIO(),
                err=err_buf,
            )
            summary = deployer.apply(host="caffeine")
            self.assertIn(
                "caffeine:/etc/modprobe.d/disable-uas.conf",
                summary["skipped_interactive_sudo"],
            )
            self.assertIn(
                "caffeine:/mnt/nvr_cache/config/config.yaml",
                summary["synced_files"],
            )
            # Ensure sudo was NEVER invoked for caffeine
            self.assertFalse(any("sudo" in " ".join(c) for c in cmds))

    def test_delete_dir_allowlist_blocks_stateful_paths(self) -> None:
        deploy.validate_delete_dir_allowed("~/monitoring/prometheus/rules")
        deploy.validate_delete_dir_allowed("~/monitoring/loki/rules/fake")
        deploy.validate_delete_dir_allowed(
            "~/monitoring/grafana/provisioning/dashboards/json"
        )
        for forbidden in (
            "~/valheim/config/bepinex",
            "~/nginx",
            "~/arr/recyclarr",
            "~/homepage/config",
            "/mnt/nvr_cache/config",
            "/mnt/nvr_cache/prometheus/rules",
            "~/other/prometheus/rules",
            "~/monitoring/prometheus/rules/../../bepinex",
            "~/monitoring/prometheus/rules/../..",
            "~/monitoring/prometheus",
        ):
            with self.assertRaises(deploy.SecurityError):
                deploy.validate_delete_dir_allowed(forbidden)

    def test_full_validate_runs_compose_yaml_json_alloy_promtool_amtool(self) -> None:
        with tempfile.TemporaryDirectory() as work_str:
            work = Path(work_str)
            repo = work / "repo"
            (repo / "common" / "docker").mkdir(parents=True)
            (repo / "common" / "alloy").mkdir(parents=True)
            (repo / "mon" / "prometheus" / "rules").mkdir(parents=True)
            (repo / "mon" / "alertmanager").mkdir(parents=True)
            (repo / "arr").mkdir(parents=True)

            (repo / "common" / "docker" / "common.yml").write_text(
                "services:\n  base:\n    restart: unless-stopped\n", encoding="utf-8"
            )
            (repo / "common" / "alloy" / "config-docker.alloy").write_text(
                "// alloy config\n", encoding="utf-8"
            )
            (repo / "mon" / "docker-compose.yml").write_text(
                "services:\n  prometheus:\n    image: prom/prometheus:v3.17.0\n",
                encoding="utf-8",
            )
            (repo / "mon" / "prometheus" / "prometheus.yml").write_text(
                "global:\n  scrape_interval: 15s\n", encoding="utf-8"
            )
            (repo / "mon" / "prometheus" / "rules" / "alerts.yml").write_text(
                "groups: []\n", encoding="utf-8"
            )
            (repo / "mon" / "alertmanager" / "alertmanager.yml").write_text(
                "route:\n  receiver: default\n", encoding="utf-8"
            )
            (repo / "mon" / "subscriptions.json").write_text(
                '{"items": []}\n', encoding="utf-8"
            )
            (repo / "arr" / "recyclarr.yml").write_text(
                "radarr:\n  main:\n    api_key: !env_var RADARR_API_KEY\n",
                encoding="utf-8",
            )

            manifest = {
                "version": 1,
                "validators": {
                    "prometheus_image": "prom/prometheus:v3.17.0",
                    "alertmanager_image": "prom/alertmanager:v0.35.1",
                },
                "hosts": {
                    "boron": {
                        "transport": "local",
                        "services": {
                            "monitoring": {
                                "order": 10,
                                "type": "compose",
                                "compose_dir": "~/monitoring",
                                "compose_file": "mon/docker-compose.yml",
                                "uses_common_yml": True,
                                "validators": ["promtool", "amtool"],
                                "env_files": [
                                    {
                                        "dest": "~/monitoring/.env",
                                        "owner": "user",
                                        "mode": "0600",
                                        "sudo": False,
                                        "on_change": "none",
                                        "vars": {
                                            "BORON_IP": "${hosts.boron.lan_ip}",
                                        },
                                    }
                                ],
                                "files": [
                                    {
                                        "src": "mon/docker-compose.yml",
                                        "dest": "~/monitoring/docker-compose.yml",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                    {
                                        "src": "mon/prometheus/prometheus.yml",
                                        "dest": "~/monitoring/prometheus/prometheus.yml",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                    {
                                        "src": "mon/alertmanager/alertmanager.yml",
                                        "dest": "~/monitoring/alertmanager/alertmanager.yml",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                    {
                                        "src": "mon/subscriptions.json",
                                        "dest": "~/monitoring/subscriptions.json",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                    {
                                        "src": "arr/recyclarr.yml",
                                        "dest": "~/monitoring/recyclarr.yml",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "on_change": "none",
                                    },
                                ],
                                "sync_dirs": [
                                    {
                                        "src": "mon/prometheus/rules",
                                        "dest": "~/monitoring/prometheus/rules",
                                        "owner": "user",
                                        "mode": "0644",
                                        "sudo": False,
                                        "delete": True,
                                        "on_change": "none",
                                    }
                                ],
                            },
                            "system": {
                                "order": 20,
                                "type": "system",
                                "files": [
                                    {
                                        "src": "common/alloy/config-docker.alloy",
                                        "dest": "/etc/alloy/config.alloy",
                                        "owner": "root:root",
                                        "mode": "0644",
                                        "sudo": True,
                                        "on_change": {
                                            "action": "systemd_reload",
                                            "unit": "alloy",
                                        },
                                    }
                                ],
                            },
                        },
                    }
                },
            }
            manifest_path = repo / "deploy-manifest.yaml"
            manifest_path.write_text(yaml.safe_dump(manifest), encoding="utf-8")

            cmds: list[list[str]] = []

            def fake_runner(
                cmd: list[str],
                *,
                input_bytes: bytes | None = None,
                cwd: Path | None = None,
                env: dict[str, str] | None = None,
            ) -> deploy.CommandResult:
                cmds.append(cmd)
                return deploy.CommandResult(returncode=0)

            deployer = deploy.Deployer(
                repo_root=repo,
                manifest_path=manifest_path,
                vault_path=self.vault_path,
                age_key_file=self.key_file,
                runner=fake_runner,
                out=io.StringIO(),
                err=io.StringIO(),
            )
            stats = deployer.validate(strict=True)
            self.assertEqual(stats["compose_stacks"], 1)
            self.assertEqual(stats["alloy_configs"], 1)
            self.assertEqual(stats["promtool_checks"], 1)
            self.assertEqual(stats["amtool_checks"], 1)
            self.assertEqual(stats["json_files"], 1)
            self.assertGreaterEqual(stats["yaml_files"], 5)

            uid_gid = f"{os.getuid()}:{os.getgid()}"
            self.assertTrue(
                any(
                    c[:2] == ["docker", "compose"] and "config" in c and "--quiet" in c
                    for c in cmds
                )
            )
            self.assertTrue(any(c[:2] == ["alloy", "validate"] for c in cmds))
            self.assertTrue(
                any(
                    "promtool" in c
                    and "prom/prometheus:v3.17.0" in c
                    and "--user" in c
                    and uid_gid in c
                    for c in cmds
                )
            )
            self.assertTrue(
                any(
                    "amtool" in c
                    and "prom/alertmanager:v0.35.1" in c
                    and "--user" in c
                    and uid_gid in c
                    for c in cmds
                )
            )


class TestRealDeployManifestIntegrity(unittest.TestCase):
    def test_real_manifest_schema_hosts_rules_and_hygiene(self) -> None:
        raw = REAL_MANIFEST.read_text(encoding="utf-8")
        manifest = deploy.load_yaml_safe(raw)
        deploy.validate_manifest_schema(manifest)

        hosts = manifest["hosts"]
        self.assertEqual(
            set(hosts.keys()),
            {"boron", "chlorine", "fluorine", "titanium", "caffeine"},
        )

        # Zero hardcoded /home/<user> paths in manifest
        self.assertNotIn("/home/", raw)

        # boron/homepage: least-privilege 5 vars + full HOMEPAGE_ALLOWED_HOSTS parity
        b_hp_vars = hosts["boron"]["services"]["homepage"]["env_files"][0]["vars"]
        self.assertEqual(
            set(b_hp_vars.keys()),
            {
                "HOMEPAGE_ALLOWED_HOSTS",
                "HOMEPAGE_VAR_BORON_IP",
                "HOMEPAGE_VAR_CHLORINE_IP",
                "HOMEPAGE_VAR_FLUORINE_IP",
                "HOMEPAGE_VAR_DOMAIN",
            },
        )
        self.assertIn("boron:3000", b_hp_vars["HOMEPAGE_ALLOWED_HOSTS"])
        self.assertIn(
            "boron.${network.tailnet_domain}:3000",
            b_hp_vars["HOMEPAGE_ALLOWED_HOSTS"],
        )

        # boron/monitoring, chlorine/jellyfin, chlorine/monitoring: uses_common_yml=False
        self.assertFalse(hosts["boron"]["services"]["monitoring"]["uses_common_yml"])
        self.assertFalse(hosts["chlorine"]["services"]["jellyfin"]["uses_common_yml"])
        self.assertFalse(hosts["chlorine"]["services"]["monitoring"]["uses_common_yml"])

        # boron/monitoring: force_recreate_on_env_change + ONLY 3 leaf delete dirs
        b_mon = hosts["boron"]["services"]["monitoring"]
        self.assertEqual(
            set(b_mon["force_recreate_on_env_change"]),
            {"alertmanager", "prometheus"},
        )
        delete_dirs = [
            d["dest"] for d in b_mon.get("sync_dirs", []) if d.get("delete")
        ]
        self.assertEqual(
            delete_dirs,
            [
                "~/monitoring/prometheus/rules",
                "~/monitoring/loki/rules/fake",
                "~/monitoring/grafana/provisioning/dashboards/json",
            ],
        )

        # chlorine: arr ordered before monitoring and monitoring depends_on arr
        c_order = deploy.resolve_service_order("chlorine", hosts["chlorine"]["services"])
        self.assertLess(c_order.index("arr"), c_order.index("monitoring"))
        self.assertIn("arr", hosts["chlorine"]["services"]["monitoring"]["depends_on"])

        # fluorine/valheim: 17 explicit sudo bepinex/*.cfg files, NO sync_dirs, player guard
        f_val = hosts["fluorine"]["services"]["valheim"]
        self.assertTrue(f_val["active_player_guard"]["enabled"])
        self.assertFalse(f_val.get("sync_dirs"))
        bep_files = [
            f for f in f_val["files"] if "/bepinex/" in f["dest"] and f["dest"].endswith(".cfg")
        ]
        self.assertEqual(len(bep_files), 17)
        self.assertTrue(all(f["sudo"] is True for f in bep_files))

        # titanium: non-Docker config-host.alloy
        t_files = {f["dest"]: f["src"] for f in hosts["titanium"]["services"]["system"]["files"]}
        self.assertEqual(t_files["/etc/alloy/config.alloy"], "common/alloy/config-host.alloy")

        # boron/monitoring: literal generic Grafana admin user
        b_mon_vars = hosts["boron"]["services"]["monitoring"]["env_files"][0]["vars"]
        self.assertEqual(b_mon_vars["GRAFANA_ADMIN_USER"], "admin")

        # caffeine/nvr: literal generic camera default usernames (not vault refs) and no unused FRIGATE_RTSP_PASSWORD
        caf_nvr_vars = hosts["caffeine"]["services"]["nvr"]["env_files"][0]["vars"]
        self.assertNotIn("FRIGATE_RTSP_PASSWORD", caf_nvr_vars)
        self.assertEqual(caf_nvr_vars["FRIGATE_CAM_POE_USER"], "admin")
        self.assertEqual(caf_nvr_vars["FRIGATE_CAM_LAN_1_USER"], "frigate")
        self.assertEqual(caf_nvr_vars["FRIGATE_CAM_LAN_2_RTSP_USER"], "admin")
        self.assertEqual(caf_nvr_vars["FRIGATE_CAM_LAN_2_ONVIF_USER"], "onvif")

        # caffeine: interactive_sudo + manual_reboot_required on disable-uas.conf
        caf_sys = hosts["caffeine"]["services"]["system"]["files"][0]
        self.assertEqual(caf_sys["dest"], "/etc/modprobe.d/disable-uas.conf")
        self.assertTrue(caf_sys["sudo"])
        self.assertTrue(caf_sys["interactive_sudo"])
        self.assertEqual(caf_sys["on_change"]["action"], "manual_reboot_required")


if __name__ == "__main__":
    unittest.main()
