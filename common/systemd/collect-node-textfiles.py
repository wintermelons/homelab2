#!/usr/bin/env python3
"""Homelab node_exporter textfile collector.

Collects:
- /var/run/reboot-required presence & age (all hosts)
- SMART health, temp, wear, and error counters via smartctl -j (all hosts)
- Valheim latest backup age & size (fluorine, if backup dir exists)
- Usenet / indexer subscription expiry countdown (boron, if subscriptions.json exists)
"""

from __future__ import annotations

import datetime as dt
import glob
import json
import os
import subprocess
import time
from pathlib import Path

TEXTFILE_DIR = Path(
    os.environ.get("NODE_TEXTFILE_DIR", "/var/lib/node_exporter/textfile_collector")
)


def atomic_write(filename: str, lines: list[str]) -> None:
    TEXTFILE_DIR.mkdir(parents=True, exist_ok=True)
    target = TEXTFILE_DIR / filename
    tmp = TEXTFILE_DIR / f".{filename}.tmp.{os.getpid()}"
    content = "\n".join(lines).rstrip() + "\n"
    tmp.write_text(content, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)


def esc(val: str) -> str:
    return (
        str(val)
        .replace("\\", "\\\\")
        .replace("\n", " ")
        .replace('"', '\\"')
        .strip()
    )


def discover_home_path(
    env_var: str, relative_subpath: str, *, is_dir: bool
) -> Path | None:
    """Resolve a per-user homelab path safely even when running as root.

    Checks an explicit environment variable override first, then scans
    /home/*/<relative_subpath> in deterministic sorted order (avoiding
    Path.home(), which resolves to /root under systemd).
    """
    override = os.environ.get(env_var, "").strip()
    if override:
        candidate = Path(override)
        try:
            if candidate.is_dir() if is_dir else candidate.is_file():
                return candidate
        except OSError:
            return None
        return None

    home_root = Path("/home")
    if not home_root.is_dir():
        return None
    try:
        entries = sorted(home_root.iterdir())
    except OSError:
        return None

    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_dir():
                continue
            candidate = entry / relative_subpath
            if candidate.is_dir() if is_dir else candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def collect_reboot_required() -> None:
    now = time.time()
    flag = Path("/var/run/reboot-required")
    if flag.exists():
        mtime = flag.stat().st_mtime
        age = max(0.0, now - mtime)
        present = 1
    else:
        mtime = 0.0
        age = 0.0
        present = 0

    lines = [
        "# HELP node_reboot_required Whether /var/run/reboot-required exists (1 = reboot needed).",
        "# TYPE node_reboot_required gauge",
        f"node_reboot_required {present}",
        "# HELP node_reboot_required_timestamp_seconds Modification timestamp of /var/run/reboot-required (0 if absent).",
        "# TYPE node_reboot_required_timestamp_seconds gauge",
        f"node_reboot_required_timestamp_seconds {mtime:.0f}",
        "# HELP node_reboot_required_age_seconds Seconds since /var/run/reboot-required was created (0 if absent).",
        "# TYPE node_reboot_required_age_seconds gauge",
        f"node_reboot_required_age_seconds {age:.0f}",
    ]
    atomic_write("reboot_required.prom", lines)


def run_smartctl(args: list[str]) -> dict | None:
    try:
        proc = subprocess.run(
            ["smartctl", *args],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if not proc.stdout.strip():
            return None
        return json.loads(proc.stdout)
    except Exception:
        return None


def collect_smart() -> None:
    scan = run_smartctl(["--scan-open", "-j"])
    devices = (scan or {}).get("devices", []) if isinstance(scan, dict) else []

    healthy_lines = [
        "# HELP smartmon_device_smart_healthy SMART overall health assessment (1 = PASSED, 0 = FAILED).",
        "# TYPE smartmon_device_smart_healthy gauge",
    ]
    temp_lines = [
        "# HELP smartmon_temperature_celsius Current drive temperature in Celsius.",
        "# TYPE smartmon_temperature_celsius gauge",
    ]
    poh_lines = [
        "# HELP smartmon_power_on_hours Drive power-on hours.",
        "# TYPE smartmon_power_on_hours gauge",
    ]
    realloc_lines = [
        "# HELP smartmon_reallocated_sectors SATA reallocated sector count (ID 5).",
        "# TYPE smartmon_reallocated_sectors gauge",
    ]
    pending_lines = [
        "# HELP smartmon_pending_sectors SATA current pending sector count (ID 197).",
        "# TYPE smartmon_pending_sectors gauge",
    ]
    uncorr_lines = [
        "# HELP smartmon_offline_uncorrectable SATA offline uncorrectable sector count (ID 198).",
        "# TYPE smartmon_offline_uncorrectable gauge",
    ]
    crc_lines = [
        "# HELP smartmon_udma_crc_errors SATA UDMA CRC error count (ID 199).",
        "# TYPE smartmon_udma_crc_errors gauge",
    ]
    nvme_wear_lines = [
        "# HELP smartmon_nvme_percentage_used NVMe percentage of endurance used (0-100+).",
        "# TYPE smartmon_nvme_percentage_used gauge",
    ]
    nvme_media_lines = [
        "# HELP smartmon_nvme_media_errors NVMe media and data integrity errors.",
        "# TYPE smartmon_nvme_media_errors gauge",
    ]
    nvme_spare_lines = [
        "# HELP smartmon_nvme_available_spare NVMe available spare percentage.",
        "# TYPE smartmon_nvme_available_spare gauge",
    ]
    nvme_crit_lines = [
        "# HELP smartmon_nvme_critical_warning NVMe critical warning bitmask (0 = healthy).",
        "# TYPE smartmon_nvme_critical_warning gauge",
    ]

    seen: set[str] = set()
    for dev in devices:
        name = dev.get("name")
        if not name or name in seen:
            continue
        if any(skip in name for skip in ("/dev/sr", "/dev/cd", "/dev/sg")):
            continue
        seen.add(name)

        dev_type = dev.get("type", "auto")
        data = run_smartctl(["-d", dev_type, "-H", "-A", "-i", "-j", name])
        if not data:
            continue

        # Skip non-SMART devices
        smart_status = data.get("smart_status")
        if not isinstance(smart_status, dict) or "passed" not in smart_status:
            continue

        model = esc(data.get("model_name") or data.get("scsi_model_name") or "unknown")
        serial = esc(data.get("serial_number") or "unknown")
        proto = esc((data.get("device") or {}).get("protocol") or dev_type)
        base_labels = f'device="{esc(name)}",model="{model}",type="{proto}"'
        full_labels = f'{base_labels},serial="{serial}"'

        passed = 1 if smart_status.get("passed") else 0
        healthy_lines.append(f"smartmon_device_smart_healthy{{{full_labels}}} {passed}")

        temp = (data.get("temperature") or {}).get("current")
        if isinstance(temp, (int, float)):
            temp_lines.append(f"smartmon_temperature_celsius{{{base_labels}}} {temp}")

        poh = (data.get("power_on_time") or {}).get("hours")
        if isinstance(poh, (int, float)):
            poh_lines.append(f"smartmon_power_on_hours{{{base_labels}}} {poh}")

        # SATA attributes
        ata_table = (data.get("ata_smart_attributes") or {}).get("table") or []
        for attr in ata_table:
            aid = attr.get("id")
            raw_val = (attr.get("raw") or {}).get("value")
            if not isinstance(raw_val, (int, float)):
                continue
            if aid == 5:
                realloc_lines.append(f"smartmon_reallocated_sectors{{{base_labels}}} {raw_val}")
            elif aid == 197:
                pending_lines.append(f"smartmon_pending_sectors{{{base_labels}}} {raw_val}")
            elif aid == 198:
                uncorr_lines.append(f"smartmon_offline_uncorrectable{{{base_labels}}} {raw_val}")
            elif aid == 199:
                crc_lines.append(f"smartmon_udma_crc_errors{{{base_labels}}} {raw_val}")

        # NVMe SMART log
        nvme = data.get("nvme_smart_health_information_log")
        if isinstance(nvme, dict):
            if isinstance(nvme.get("percentage_used"), (int, float)):
                nvme_wear_lines.append(
                    f'smartmon_nvme_percentage_used{{{base_labels}}} {nvme["percentage_used"]}'
                )
            if isinstance(nvme.get("media_errors"), (int, float)):
                nvme_media_lines.append(
                    f'smartmon_nvme_media_errors{{{base_labels}}} {nvme["media_errors"]}'
                )
            if isinstance(nvme.get("available_spare"), (int, float)):
                nvme_spare_lines.append(
                    f'smartmon_nvme_available_spare{{{base_labels}}} {nvme["available_spare"]}'
                )
            if isinstance(nvme.get("critical_warning"), (int, float)):
                nvme_crit_lines.append(
                    f'smartmon_nvme_critical_warning{{{base_labels}}} {nvme["critical_warning"]}'
                )

    all_sections = [
        healthy_lines,
        temp_lines,
        poh_lines,
        realloc_lines,
        pending_lines,
        uncorr_lines,
        crc_lines,
        nvme_wear_lines,
        nvme_media_lines,
        nvme_spare_lines,
        nvme_crit_lines,
    ]
    out: list[str] = []
    for section in all_sections:
        if len(section) > 2:
            out.extend(section)
    if out:
        atomic_write("smartmon.prom", out)


def collect_valheim_backup() -> None:
    backup_dir = discover_home_path(
        "VALHEIM_BACKUP_DIR", "valheim/config/backups", is_dir=True
    )
    if backup_dir is None:
        return
    files = sorted(glob.glob(str(backup_dir / "worlds-*.zip")))
    now = time.time()
    if files:
        latest = max(files, key=lambda p: os.path.getmtime(p))
        st = os.stat(latest)
        mtime = st.st_mtime
        age = max(0.0, now - mtime)
        size = st.st_size
        count = len(files)
    else:
        mtime = 0.0
        age = 999999.0
        size = 0
        count = 0

    lines = [
        "# HELP valheim_backup_latest_timestamp_seconds Unix timestamp of newest Valheim world backup.",
        "# TYPE valheim_backup_latest_timestamp_seconds gauge",
        f"valheim_backup_latest_timestamp_seconds {mtime:.0f}",
        "# HELP valheim_backup_age_seconds Age in seconds of newest Valheim world backup.",
        "# TYPE valheim_backup_age_seconds gauge",
        f"valheim_backup_age_seconds {age:.0f}",
        "# HELP valheim_backup_count Number of Valheim backup archives currently retained.",
        "# TYPE valheim_backup_count gauge",
        f"valheim_backup_count {count}",
        "# HELP valheim_backup_latest_size_bytes Size in bytes of newest Valheim world backup.",
        "# TYPE valheim_backup_latest_size_bytes gauge",
        f"valheim_backup_latest_size_bytes {size}",
    ]
    atomic_write("valheim_backup.prom", lines)


def collect_subscriptions() -> None:
    sub_file = discover_home_path(
        "SUBSCRIPTIONS_FILE", "monitoring/subscriptions.json", is_dir=False
    )
    if sub_file is None:
        return
    try:
        data = json.loads(sub_file.read_text(encoding="utf-8"))
    except Exception:
        return

    now = time.time()
    ts_lines = [
        "# HELP homelab_subscription_expiry_timestamp_seconds Expiration date (Unix epoch) of tracked Usenet/indexer subscriptions.",
        "# TYPE homelab_subscription_expiry_timestamp_seconds gauge",
    ]
    days_lines = [
        "# HELP homelab_subscription_days_remaining Days remaining until subscription expiration.",
        "# TYPE homelab_subscription_days_remaining gauge",
    ]

    for item in data.get("subscriptions", []):
        provider = esc(item.get("provider", "unknown"))
        category = esc(item.get("category", "unknown"))
        expiry_str = item.get("expiry")
        if not expiry_str:
            continue
        try:
            expiry_dt = dt.datetime.strptime(expiry_str, "%Y-%m-%d").replace(
                tzinfo=dt.timezone.utc
            )
        except ValueError:
            continue
        ts = expiry_dt.timestamp()
        days = (ts - now) / 86400.0
        labels = f'provider="{provider}",category="{category}"'
        ts_lines.append(f"homelab_subscription_expiry_timestamp_seconds{{{labels}}} {ts:.0f}")
        days_lines.append(f"homelab_subscription_days_remaining{{{labels}}} {days:.2f}")

    if len(ts_lines) > 2:
        atomic_write("subscriptions.prom", ts_lines + days_lines)


def main() -> None:
    collect_reboot_required()
    collect_smart()
    collect_valheim_backup()
    collect_subscriptions()


if __name__ == "__main__":
    main()
