#!/usr/bin/env python3
"""Download and install Thunderstore server-side BepInEx mods into ~/valheim/config/bepinex/."""
import io
import json
import os
import shutil
import urllib.request
import zipfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent / "config" / "bepinex"
PLUGINS_DIR = BASE_DIR / "plugins"
PATCHERS_DIR = BASE_DIR / "patchers"

PACKAGES = [
    ("ValheimModding", "YamlDotNet"),
    ("ArgusMagnus", "ServersideQoL"),
    ("ArgusMagnus", "ServersideQoL_AutoStore"),
    ("ArgusMagnus", "ServersideQoL_AutoProcess"),
    ("ArgusMagnus", "ServersideQoL_PrefabConfigurator"),
    ("ArgusMagnus", "ServersideQoL_AutoDoors"),
    ("ArgusMagnus", "ServersideQoL_JustSleep"),
    ("ArgusMagnus", "ServersideQoL_LetItFloat"),
    ("ArgusMagnus", "ServersideQoL_MultiplayerTweaks"),
    ("ArgusMagnus", "ServersideQoL_AutoMapTables"),
    ("ArgusMagnus", "ServersideQoL_ContainerSigns"),
    ("ArgusMagnus", "ServersideQoL_ContainerSizes"),
    ("ArgusMagnus", "ServersideQoL_Player"),
    ("ArgusMagnus", "ServersideQoL_TameAssist"),
    ("ArgusMagnus", "ServersideQoL_Treesurrection"),
    ("ArgusMagnus", "ServersideQoL_AutoPortalHub"),
    ("ArgusMagnus", "ServersideQoL_Recycler"),
]

SKIP_ROOT_FILES = {"icon.png", "manifest.json", "readme.md", "changelog.md", "license", "license.md", "license.txt"}

def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()

def main():
    PLUGINS_DIR.mkdir(parents=True, exist_ok=True)
    PATCHERS_DIR.mkdir(parents=True, exist_ok=True)

    for ns, name in PACKAGES:
        meta = json.loads(fetch_bytes(f"https://thunderstore.io/api/experimental/package/{ns}/{name}/"))
        latest = meta["latest"]
        ver = latest["version_number"]
        dl_url = latest["download_url"]
        data = fetch_bytes(dl_url)
        pkg_dir = f"{ns}-{name}"

        # Clean previous install of this package
        for parent in (PLUGINS_DIR, PATCHERS_DIR):
            target = parent / pkg_dir
            if target.exists():
                shutil.rmtree(target)

        installed = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                parts = Path(info.filename).parts
                low0 = parts[0].lower()

                if low0 == "plugins" and len(parts) > 1:
                    dest = PLUGINS_DIR / pkg_dir / Path(*parts[1:])
                elif low0 == "patchers" and len(parts) > 1:
                    dest = PATCHERS_DIR / pkg_dir / Path(*parts[1:])
                elif low0 == "bepinex" and len(parts) > 2 and parts[1].lower() in ("plugins", "patchers"):
                    sub = PLUGINS_DIR if parts[1].lower() == "plugins" else PATCHERS_DIR
                    dest = sub / pkg_dir / Path(*parts[2:])
                elif len(parts) == 1 and low0 in SKIP_ROOT_FILES:
                    continue
                else:
                    dest = PLUGINS_DIR / pkg_dir / Path(*parts)

                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                installed.append(str(dest.relative_to(BASE_DIR)))
        print(f"[OK] {ns}/{name} {ver} -> {installed}")

if __name__ == "__main__":
    main()
