#!/usr/bin/env python3
"""Generate all 5 provisioned Grafana dashboards for the homelab monitoring stack."""

from __future__ import annotations

import json
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent / "provisioning" / "dashboards" / "json"
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}


def prom_target(expr: str, legend: str = "", ref_id: str = "A", instant: bool = False) -> dict:
    t = {
        "datasource": PROM,
        "expr": expr,
        "legendFormat": legend,
        "refId": ref_id,
    }
    if instant:
        t["instant"] = True
        t["range"] = False
    return t


def loki_target(expr: str, ref_id: str = "A") -> dict:
    return {
        "datasource": LOKI,
        "expr": expr,
        "refId": ref_id,
        "queryType": "range",
    }


def stat_panel(
    pid: int,
    title: str,
    expr: str,
    x: int,
    y: int,
    w: int = 4,
    h: int = 4,
    unit: str = "short",
    decimals: int | None = None,
    thresholds: list[dict] | None = None,
    mappings: list[dict] | None = None,
    legend: str = "",
) -> dict:
    defaults: dict = {
        "unit": unit,
        "thresholds": {
            "mode": "absolute",
            "steps": thresholds or [{"color": "green", "value": None}],
        },
        "mappings": mappings or [],
    }
    if decimals is not None:
        defaults["decimals"] = decimals
    return {
        "id": pid,
        "type": "stat",
        "title": title,
        "datasource": PROM,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [prom_target(expr, legend=legend, instant=True)],
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "colorMode": "value",
            "graphMode": "none",
            "textMode": "auto",
            "orientation": "auto",
        },
    }


def ts_panel(
    pid: int,
    title: str,
    targets: list[dict],
    x: int,
    y: int,
    w: int = 12,
    h: int = 8,
    unit: str = "short",
    min_val: float | None = None,
    max_val: float | None = None,
    fill_opacity: int = 15,
) -> dict:
    defaults: dict = {
        "unit": unit,
        "custom": {
            "drawStyle": "line",
            "lineInterpolation": "smooth",
            "lineWidth": 2,
            "fillOpacity": fill_opacity,
            "showPoints": "never",
            "spanNulls": True,
        },
    }
    if min_val is not None:
        defaults["min"] = min_val
    if max_val is not None:
        defaults["max"] = max_val
    return {
        "id": pid,
        "type": "timeseries",
        "title": title,
        "datasource": PROM,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": targets,
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "options": {
            "legend": {"displayMode": "list", "placement": "bottom", "calcs": ["lastNotNull", "max"]},
            "tooltip": {"mode": "multi", "sort": "desc"},
        },
    }


def bargauge_panel(
    pid: int,
    title: str,
    expr: str,
    legend: str,
    x: int,
    y: int,
    w: int = 12,
    h: int = 8,
    unit: str = "percent",
    min_val: float = 0,
    max_val: float = 100,
    thresholds: list[dict] | None = None,
) -> dict:
    return {
        "id": pid,
        "type": "bargauge",
        "title": title,
        "datasource": PROM,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [prom_target(expr, legend=legend, instant=True)],
        "fieldConfig": {
            "defaults": {
                "unit": unit,
                "min": min_val,
                "max": max_val,
                "thresholds": {
                    "mode": "absolute",
                    "steps": thresholds
                    or [
                        {"color": "green", "value": None},
                        {"color": "yellow", "value": 75},
                        {"color": "red", "value": 90},
                    ],
                },
            },
            "overrides": [],
        },
        "options": {
            "displayMode": "gradient",
            "orientation": "horizontal",
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "showUnfilled": True,
        },
    }


def logs_panel(
    pid: int,
    title: str,
    expr: str,
    x: int,
    y: int,
    w: int = 24,
    h: int = 10,
) -> dict:
    return {
        "id": pid,
        "type": "logs",
        "title": title,
        "datasource": LOKI,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [loki_target(expr)],
        "options": {
            "showTime": True,
            "showLabels": True,
            "showCommonLabels": False,
            "wrapLogMessage": True,
            "prettifyLogMessage": False,
            "enableLogDetails": True,
            "dedupStrategy": "none",
            "sortOrder": "Descending",
        },
    }


def row_panel(pid: int, title: str, y: int) -> dict:
    return {
        "id": pid,
        "type": "row",
        "title": title,
        "gridPos": {"x": 0, "y": y, "w": 24, "h": 1},
        "collapsed": False,
    }


def base_dashboard(
    uid: str,
    title: str,
    tags: list[str],
    panels: list[dict],
    templating: list[dict] | None = None,
) -> dict:
    return {
        "uid": uid,
        "title": title,
        "tags": tags,
        "timezone": "America/Los_Angeles",
        "schemaVersion": 39,
        "version": 1,
        "refresh": "30s",
        "editable": True,
        "time": {"from": "now-6h", "to": "now"},
        "templating": {"list": templating or []},
        "panels": panels,
    }


def build_fleet_overview() -> dict:
    panels = [
        # KPI Row (y=0..3)
        stat_panel(
            1,
            "Hosts Up",
            'count(up{job="node"} == 1) + scalar(count(probe_success{job="blackbox-icmp",host="caffeine"} == 1) or vector(0))',
            0, 0, w=4, h=4,
            thresholds=[{"color": "red", "value": None}, {"color": "yellow", "value": 4}, {"color": "green", "value": 5}],
        ),
        stat_panel(
            2,
            "Active Alerts",
            'count(ALERTS{alertstate="firing",alertname!="Watchdog"}) or vector(0)',
            4, 0, w=4, h=4,
            thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}],
        ),
        stat_panel(
            3,
            "Pending Reboots",
            'sum(node_reboot_required) or vector(0)',
            8, 0, w=4, h=4,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 1}],
        ),
        stat_panel(
            4,
            "Router Ping (ms)",
            'probe_duration_seconds{job="blackbox-icmp",host="router"} * 1000',
            12, 0, w=4, h=4, unit="ms", decimals=2,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 10}, {"color": "red", "value": 50}],
        ),
        stat_panel(
            5,
            "Min TLS Cert Days",
            'min((probe_ssl_earliest_cert_expiry{job="blackbox-http"} - time()) / 86400)',
            16, 0, w=4, h=4, unit="d", decimals=1,
            thresholds=[{"color": "red", "value": None}, {"color": "yellow", "value": 14}, {"color": "green", "value": 30}],
        ),
        stat_panel(
            6,
            "SMART Failing Drives",
            'count(smartmon_device_smart_healthy == 0) or vector(0)',
            20, 0, w=4, h=4,
            thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}],
        ),
        # Compute Row (y=4..11)
        ts_panel(
            7,
            "CPU Utilization by Host (%)",
            [prom_target('(1 - avg by (host) (rate(node_cpu_seconds_total{mode="idle"}[5m]))) * 100', "{{host}}")],
            0, 4, w=12, h=8, unit="percent", min_val=0, max_val=100,
        ),
        ts_panel(
            8,
            "Memory Utilization by Host (%)",
            [prom_target('(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100', "{{host}}")],
            12, 4, w=12, h=8, unit="percent", min_val=0, max_val=100,
        ),
        # Storage & Thermals Row (y=12..19)
        bargauge_panel(
            9,
            "Filesystem Usage by Host & Mount (%)",
            '(1 - (node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs|ramfs|devtmpfs|fuse.*",mountpoint!~"/boot/efi|/snap.*"} / node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs|ramfs|devtmpfs|fuse.*",mountpoint!~"/boot/efi|/snap.*"})) * 100',
            "{{host}}:{{mountpoint}}",
            0, 12, w=12, h=8, unit="percent",
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 80}, {"color": "red", "value": 90}],
        ),
        ts_panel(
            10,
            "Drive & Hardware Temperatures (°C)",
            [
                prom_target('smartmon_temperature_celsius', "{{host}} {{device}} ({{model}})", "A"),
                prom_target('max by (host) (node_hwmon_temp_celsius{chip!~"iwlwifi.*"})', "{{host}} max sensor", "B"),
            ],
            12, 12, w=12, h=8, unit="celsius",
        ),
        # Network, Uptime & Subscriptions Row (y=20..27)
        ts_panel(
            11,
            "Host Network Throughput (Rx + Tx)",
            [
                prom_target('sum by (host) (rate(node_network_receive_bytes_total{device!~"lo|docker.*|br-.*|veth.*|tailscale.*"}[5m]))', "{{host}} Rx", "A"),
                prom_target('-sum by (host) (rate(node_network_transmit_bytes_total{device!~"lo|docker.*|br-.*|veth.*|tailscale.*"}[5m]))', "{{host}} Tx", "B"),
            ],
            0, 20, w=12, h=8, unit="Bps",
        ),
        bargauge_panel(
            12,
            "Host Uptime (Days) & Subscription Expiry",
            '(time() - node_boot_time_seconds) / 86400',
            "{{host}} uptime",
            12, 20, w=6, h=8, unit="d", min_val=0, max_val=90,
            thresholds=[{"color": "blue", "value": None}, {"color": "green", "value": 1}],
        ),
        bargauge_panel(
            13,
            "Usenet / Indexer Days Remaining",
            'homelab_subscription_days_remaining',
            "{{provider}} ({{category}})",
            18, 20, w=6, h=8, unit="d", min_val=0, max_val=730,
            thresholds=[{"color": "red", "value": None}, {"color": "yellow", "value": 30}, {"color": "green", "value": 90}],
        ),
        # Synchronized Logs Row (y=28..38)
        row_panel(14, "Synchronized Fleet System & Kernel Logs (Errors / Warnings)", 28),
        logs_panel(
            15,
            "Cross-Host Systemd & Kernel Warnings/Errors",
            '{source=~"systemd|kernel", level=~"emerg|alert|crit|err|warning"}',
            0, 29, w=24, h=10,
        ),
    ]
    return base_dashboard(
        "homelab-fleet-overview",
        "1. Homelab Fleet & Infrastructure Overview",
        ["homelab", "fleet", "infrastructure"],
        panels,
    )


def build_media_jellyfin() -> dict:
    host_var = {
        "name": "host",
        "label": "Media Host",
        "type": "query",
        "datasource": PROM,
        "query": 'label_values(up{job="node"}, host)',
        "current": {"selected": True, "text": "chlorine", "value": "chlorine"},
        "refresh": 2,
        "includeAll": False,
        "multi": False,
    }
    panels = [
        stat_panel(
            1,
            "Public HTTPS (Jellyfin)",
            'probe_success{job="blackbox-http",service="jellyfin"}',
            0, 0, w=3, h=4,
            thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}],
            mappings=[{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}],
        ),
        stat_panel(
            2,
            "Active Streams",
            'count(jellyfin_now_playing_state) or vector(0)',
            3, 0, w=3, h=4,
            thresholds=[{"color": "blue", "value": None}, {"color": "green", "value": 1}],
        ),
        stat_panel(
            3,
            "Transcoding Streams",
            'jellyfin_transcoding_sessions or count(jellyfin_now_playing_state{play_method="Transcode"}) or vector(0)',
            6, 0, w=3, h=4,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 2}, {"color": "red", "value": 4}],
        ),
        stat_panel(
            4,
            "Movies / Series",
            'jellyfin_media_count{type="Movie"}',
            9, 0, w=3, h=4,
            thresholds=[{"color": "blue", "value": None}],
        ),
        stat_panel(
            5,
            "Episodes",
            'jellyfin_media_count{type="Episode"}',
            12, 0, w=3, h=4,
            thresholds=[{"color": "blue", "value": None}],
        ),
        stat_panel(
            6,
            "Users",
            'count(jellyfin_user_account)',
            15, 0, w=3, h=4,
            thresholds=[{"color": "blue", "value": None}],
        ),
        stat_panel(
            13,
            "Jellyfin Container RAM",
            'container_memory_working_set_bytes{host="$host",name="jellyfin"}',
            18, 0, w=3, h=4, unit="bytes",
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 4294967296}],
        ),
        stat_panel(
            14,
            "Media Storage Free (/hdd)",
            'node_filesystem_avail_bytes{host="$host",mountpoint="/hdd"}',
            21, 0, w=3, h=4, unit="bytes",
            thresholds=[{"color": "red", "value": None}, {"color": "yellow", "value": 536870912000}, {"color": "green", "value": 1099511627776}],
        ),
        ts_panel(
            7,
            "Jellyfin Streams, Direct Play & Transcoding",
            [
                prom_target('count(jellyfin_now_playing_state) or vector(0)', "Active Streams", "A"),
                prom_target('jellyfin_transcoding_sessions or count(jellyfin_now_playing_state{play_method="Transcode"}) or vector(0)', "Transcoding", "B"),
                prom_target('count(jellyfin_now_playing_state{play_method!="Transcode"}) or vector(0)', "Direct Play / Stream", "C"),
                prom_target('count(count by (username) (jellyfin_now_playing_state)) or vector(0)', "Active Users", "D"),
            ],
            0, 4, w=12, h=8, unit="short", min_val=0,
        ),
        ts_panel(
            8,
            "Jellyfin Library Growth & Container CPU ($host)",
            [
                prom_target('rate(container_cpu_usage_seconds_total{host="$host",name="jellyfin"}[5m]) * 100', "Jellyfin Container CPU %", "A"),
                prom_target('(1 - avg(rate(node_cpu_seconds_total{host="$host",mode="idle"}[5m]))) * 100', "$host Total CPU %", "B"),
            ],
            12, 4, w=12, h=8, unit="percent", min_val=0,
        ),
        ts_panel(
            9,
            "Host Disk Read/Write I/O ($host)",
            [
                prom_target('sum by (device) (rate(node_disk_read_bytes_total{host="$host",device=~"sd.*|nvme.*"}[5m]))', "{{device}} Read", "A"),
                prom_target('-sum by (device) (rate(node_disk_written_bytes_total{host="$host",device=~"sd.*|nvme.*"}[5m]))', "{{device}} Write", "B"),
            ],
            0, 12, w=12, h=8, unit="Bps",
        ),
        ts_panel(
            10,
            "Host Network Throughput & Public Latency ($host)",
            [
                prom_target('sum(rate(node_network_receive_bytes_total{host="$host",device!~"lo|docker.*|br-.*|veth.*"}[5m]))', "Rx", "A"),
                prom_target('-sum(rate(node_network_transmit_bytes_total{host="$host",device!~"lo|docker.*|br-.*|veth.*"}[5m]))', "Tx", "B"),
            ],
            12, 12, w=12, h=8, unit="Bps",
        ),
        row_panel(11, "Synchronized Jellyfin Container Logs", 20),
        logs_panel(
            12,
            "Jellyfin Logs ({container=\"jellyfin\"})",
            '{container="jellyfin"}',
            0, 21, w=24, h=10,
        ),
    ]
    return base_dashboard(
        "homelab-media-jellyfin",
        "2. Media (Jellyfin)",
        ["homelab", "media", "jellyfin"],
        panels,
        templating=[host_var],
    )


def build_download_stack() -> dict:
    host_var = {
        "name": "host",
        "label": "Download Host",
        "type": "query",
        "datasource": PROM,
        "query": 'label_values(up{job="node"}, host)',
        "current": {"selected": True, "text": "chlorine", "value": "chlorine"},
        "refresh": 2,
        "includeAll": False,
        "multi": False,
    }
    panels = [
        stat_panel(1, "Radarr Movies", 'radarr_movie_total', 0, 0, w=4, h=4, thresholds=[{"color": "blue", "value": None}]),
        stat_panel(2, "Sonarr Series", 'sonarr_series_total', 4, 0, w=4, h=4, thresholds=[{"color": "blue", "value": None}]),
        stat_panel(
            3,
            "*arr Health Warnings",
            '(sum(radarr_system_health_issues{source!="AllowedHostsCheck"}) or vector(0)) + (sum(sonarr_system_health_issues{source!="AllowedHostsCheck"}) or vector(0)) + (sum(prowlarr_system_health_issues{source!="AllowedHostsCheck"}) or vector(0)) + (sum(bazarr_system_health_issues{issue!="Host name checking disabled"}) or vector(0))',
            8, 0, w=4, h=4,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 1}, {"color": "red", "value": 3}],
        ),
        stat_panel(
            4,
            "Active Queue (*arr)",
            '(sum(radarr_queue_total) or vector(0)) + (sum(sonarr_queue_total) or vector(0))',
            12, 0, w=4, h=4,
            thresholds=[{"color": "blue", "value": None}],
        ),
        stat_panel(
            5,
            "NZBGet Download Rate",
            'rate(nzbget_downloaded_total_bytes[2m]) or vector(0)',
            16, 0, w=4, h=4, unit="Bps",
            thresholds=[{"color": "green", "value": None}],
        ),
        stat_panel(
            6,
            "/hdd Used %",
            '(1 - (node_filesystem_avail_bytes{host="$host",mountpoint="/hdd"} / node_filesystem_size_bytes{host="$host",mountpoint="/hdd"})) * 100',
            20, 0, w=4, h=4, unit="percent", decimals=1,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 80}, {"color": "red", "value": 90}],
        ),
        ts_panel(
            7,
            "NZBGet Download Speed & Remaining Queue",
            [
                prom_target('rate(nzbget_downloaded_total_bytes[2m])', "Download Rate (B/s)", "A"),
                prom_target('nzbget_queue_remaining_bytes', "Remaining Queue (bytes)", "B"),
            ],
            0, 4, w=12, h=8, unit="Bps", min_val=0,
        ),
        ts_panel(
            8,
            "*arr Library & Missing Counts",
            [
                prom_target('radarr_movie_missing_total', "Radarr Missing Movies", "A"),
                prom_target('sonarr_episode_missing_total', "Sonarr Missing Episodes", "B"),
                prom_target('bazarr_subtitles_monitored_total', "Bazarr Monitored Subtitles", "C"),
                prom_target('bazarr_subtitles_missing_total', "Bazarr Missing Subtitles", "D"),
            ],
            12, 4, w=12, h=8, unit="short", min_val=0,
        ),
        ts_panel(
            9,
            "*arr & NZBGet Container Memory Usage",
            [
                prom_target('container_memory_working_set_bytes{host="$host",name=~"radarr|sonarr|prowlarr|bazarr|nzbget|recyclarr"}', "{{name}}", "A"),
            ],
            0, 12, w=12, h=8, unit="bytes", min_val=0,
        ),
        ts_panel(
            10,
            "Disk Write I/O ($host) & Prowlarr Indexers",
            [
                prom_target('sum by (device) (rate(node_disk_written_bytes_total{host="$host",device=~"sd.*|nvme.*"}[5m]))', "{{device}} Write B/s", "A"),
            ],
            12, 12, w=12, h=8, unit="Bps", min_val=0,
        ),
        row_panel(11, "Future Torrent Client Slot (qBittorrent Exporter Ready)", 20),
        ts_panel(
            12,
            "Torrent Throughput & Active Torrents (Ready for qbittorrent-exporter)",
            [
                prom_target('qbittorrent_global_download_speed_bytes', "Download Speed", "A"),
                prom_target('qbittorrent_global_upload_speed_bytes', "Upload Speed", "B"),
            ],
            0, 21, w=24, h=6, unit="Bps", min_val=0,
        ),
        row_panel(13, "Synchronized Download Stack Container Logs", 27),
        logs_panel(
            14,
            "Download Stack Logs (radarr / sonarr / prowlarr / bazarr / nzbget / recyclarr)",
            '{container=~"radarr|sonarr|prowlarr|bazarr|nzbget|recyclarr"}',
            0, 28, w=24, h=10,
        ),
    ]
    return base_dashboard(
        "homelab-download-stack",
        "3. Download Stack (*arr + NZBGet + Torrents)",
        ["homelab", "arr", "nzbget", "downloads"],
        panels,
        templating=[host_var],
    )


def build_nvr_frigate() -> dict:
    panels = [
        stat_panel(
            1,
            "caffeine Host Reachability (ICMP)",
            'probe_success{job="blackbox-icmp",host="caffeine"}',
            0, 0, w=4, h=4,
            thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}],
            mappings=[{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}],
        ),
        stat_panel(
            2,
            "Frigate UI Probe (:8971)",
            'probe_success{job="blackbox-http",service="frigate"}',
            4, 0, w=4, h=4,
            thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}],
            mappings=[{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}],
        ),
        stat_panel(
            3,
            "Total Detection FPS",
            'sum(frigate_detection_fps)',
            8, 0, w=4, h=4, unit="short", decimals=1,
            thresholds=[{"color": "blue", "value": None}],
        ),
        stat_panel(
            4,
            "iGPU Inference Latency",
            'avg(frigate_detector_inference_speed)',
            12, 0, w=4, h=4, unit="ms", decimals=1,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 25}, {"color": "red", "value": 50}],
        ),
        stat_panel(
            5,
            "caffeine CPU %",
            '(1 - avg(rate(node_cpu_seconds_total{host="caffeine",mode="idle"}[5m]))) * 100',
            16, 0, w=4, h=4, unit="percent", decimals=1,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 75}, {"color": "red", "value": 90}],
        ),
        stat_panel(
            6,
            "Frigate UI Latency",
            'probe_duration_seconds{job="blackbox-http",service="frigate"} * 1000',
            20, 0, w=4, h=4, unit="ms", decimals=1,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 250}],
        ),
        ts_panel(
            7,
            "Per-Camera FPS & Skipped FPS (Activates with Frigate /api/metrics)",
            [
                prom_target('frigate_camera_fps', "{{camera_name}} FPS", "A"),
                prom_target('frigate_camera_skipped_fps', "{{camera_name}} Skipped FPS", "B"),
            ],
            0, 4, w=12, h=8, unit="short", min_val=0,
        ),
        ts_panel(
            8,
            "Detector Inference Speed (ms) & Detections",
            [
                prom_target('frigate_detector_inference_speed', "{{name}} inference ms", "A"),
                prom_target('frigate_detection_fps', "Detection FPS", "B"),
            ],
            12, 4, w=12, h=8, unit="ms", min_val=0,
        ),
        ts_panel(
            9,
            "caffeine Storage & SMART Wear (/mnt/nvr_cache & /mnt/nvr_storage)",
            [
                prom_target('(1 - (node_filesystem_avail_bytes{host="caffeine",mountpoint=~"/|/mnt/nvr_cache|/mnt/nvr_storage"} / node_filesystem_size_bytes{host="caffeine",mountpoint=~"/|/mnt/nvr_cache|/mnt/nvr_storage"})) * 100', "{{mountpoint}} used %", "A"),
                prom_target('smartmon_nvme_percentage_used{host="caffeine"}', "{{device}} NVMe wear %", "B"),
            ],
            0, 12, w=12, h=8, unit="percent", min_val=0, max_val=100,
        ),
        ts_panel(
            10,
            "caffeine Drive & CPU Temperatures (°C)",
            [
                prom_target('smartmon_temperature_celsius{host="caffeine"}', "{{device}} ({{model}})", "A"),
                prom_target('max(node_hwmon_temp_celsius{host="caffeine",chip!~"iwlwifi.*"})', "caffeine max hwmon", "B"),
            ],
            12, 12, w=12, h=8, unit="celsius",
        ),
        row_panel(11, "Synchronized Frigate & caffeine Kernel Logs (Activates with caffeine Alloy)", 20),
        logs_panel(
            12,
            "Frigate Container Logs",
            '{host="caffeine", container="frigate"}',
            0, 21, w=12, h=10,
        ),
        logs_panel(
            13,
            "caffeine Kernel Logs (Watch i915 / USB / NVMe)",
            '{host="caffeine", source="kernel"}',
            12, 21, w=12, h=10,
        ),
    ]
    return base_dashboard(
        "homelab-nvr-frigate",
        "4. NVR & Cameras (Frigate)",
        ["homelab", "nvr", "frigate", "caffeine"],
        panels,
    )


def build_gaming_valheim() -> dict:
    panels = [
        stat_panel(
            1,
            "Valheim Status",
            'up{job="valheim-status"}',
            0, 0, w=4, h=4,
            thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}],
            mappings=[{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"}, "1": {"text": "ONLINE", "color": "green"}}}],
        ),
        stat_panel(
            2,
            "Active Players",
            'valheim_player_count',
            4, 0, w=4, h=4,
            thresholds=[{"color": "blue", "value": None}, {"color": "green", "value": 1}],
        ),
        stat_panel(
            3,
            "Last Backup Age (Hours)",
            'valheim_backup_age_seconds / 3600',
            8, 0, w=4, h=4, unit="h", decimals=2,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 6.5}, {"color": "red", "value": 8}],
        ),
        stat_panel(
            4,
            "Retained Backups",
            'valheim_backup_count',
            12, 0, w=4, h=4,
            thresholds=[{"color": "red", "value": None}, {"color": "green", "value": 1}],
        ),
        stat_panel(
            5,
            "Valheim Container RAM",
            'container_memory_working_set_bytes{host="fluorine",name="valheim"}',
            16, 0, w=4, h=4, unit="bytes",
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 4294967296}, {"color": "red", "value": 6442450944}],
        ),
        stat_panel(
            6,
            "fluorine Host CPU %",
            '(1 - avg(rate(node_cpu_seconds_total{host="fluorine",mode="idle"}[5m]))) * 100',
            20, 0, w=4, h=4, unit="percent", decimals=1,
            thresholds=[{"color": "green", "value": None}, {"color": "yellow", "value": 75}, {"color": "red", "value": 90}],
        ),
        ts_panel(
            7,
            "Active Valheim Players (Live & Historical)",
            [prom_target('valheim_player_count', "Active Players", "A")],
            0, 4, w=12, h=8, unit="short", min_val=0,
        ),
        ts_panel(
            8,
            "Valheim Container Memory & CPU Trend",
            [
                prom_target('container_memory_working_set_bytes{host="fluorine",name="valheim"}', "Valheim Working Set RAM", "A"),
            ],
            12, 4, w=12, h=8, unit="bytes", min_val=0,
        ),
        ts_panel(
            9,
            "Valheim World Backup Freshness (Hours)",
            [prom_target('valheim_backup_age_seconds / 3600', "Backup Age (hours)", "A")],
            0, 12, w=12, h=8, unit="h", min_val=0,
        ),
        ts_panel(
            10,
            "fluorine Host Network & CPU",
            [
                prom_target('sum(rate(node_network_receive_bytes_total{host="fluorine",device!~"lo|docker.*|br-.*|veth.*"}[5m]))', "Rx B/s", "A"),
                prom_target('-sum(rate(node_network_transmit_bytes_total{host="fluorine",device!~"lo|docker.*|br-.*|veth.*"}[5m]))', "Tx B/s", "B"),
            ],
            12, 12, w=12, h=8, unit="Bps",
        ),
        row_panel(11, "Synchronized Valheim Server Logs", 20),
        logs_panel(
            12,
            "Valheim Container Logs ({host=\"fluorine\", container=\"valheim\"})",
            '{host="fluorine", container="valheim"}',
            0, 21, w=24, h=10,
        ),
    ]
    return base_dashboard(
        "homelab-gaming-valheim",
        "5. Gaming (Valheim & Game Servers)",
        ["homelab", "gaming", "valheim", "fluorine"],
        panels,
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    dashboards = {
        "01-fleet-overview.json": build_fleet_overview(),
        "02-media-jellyfin.json": build_media_jellyfin(),
        "03-download-stack.json": build_download_stack(),
        "04-nvr-frigate.json": build_nvr_frigate(),
        "05-gaming-valheim.json": build_gaming_valheim(),
    }
    for fname, obj in dashboards.items():
        path = OUT_DIR / fname
        path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {path}")


if __name__ == "__main__":
    main()
