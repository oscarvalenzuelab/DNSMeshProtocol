#!/usr/bin/env python3
"""Turn a GitHub release's asset list into the platform entries of the download page.

The docs site renders its download links from this, so they follow the newest
release instead of a version typed into the page. The table below is the page
order, and each row names the file a platform ships as. An asset that matches
no row is skipped. A platform with no matching asset is left out of the page
rather than shown as a dead link.

ARM Linux builds exist, but the page does not offer them. They stay reachable
from the releases link.

classify_assets and build_payload do no I/O, so they can be tested without
the network.
"""

from __future__ import annotations

from fnmatch import fnmatchcase

MIB = 1048576

# (id, label, filename glob) in display order.
PLATFORMS: tuple[tuple[str, str, str], ...] = (
    ("macos-arm64", "Mac — Apple Silicon", "*_aarch64.dmg"),
    ("macos-x64", "Mac — Intel", "*_x64.dmg"),
    ("windows-x64", "Windows", "*_x64-setup.exe"),
    ("linux-deb-amd64", "Linux — Debian / Ubuntu", "*_amd64.deb"),
    ("linux-rpm-x86_64", "Linux — Fedora / RHEL", "*.x86_64.rpm"),
    ("linux-appimage-amd64", "Linux — AppImage", "*_amd64.AppImage"),
    ("android", "Android — sideload APK", "*.apk"),
)


def classify_assets(assets: list[dict]) -> list[dict]:
    """Return one entry per platform that has an asset, in PLATFORMS order."""
    entries = []
    for platform_id, label, pattern in PLATFORMS:
        for asset in assets:
            if fnmatchcase(asset["name"], pattern):
                entries.append({
                    "id": platform_id,
                    "label": label,
                    "filename": asset["name"],
                    "url": asset["browser_download_url"],
                    "size_mb": asset["size"] // MIB,
                })
                break
    return entries


def build_payload(release: dict) -> dict:
    """Describe a GitHub release (as returned by the releases API) for the page."""
    return {
        "version": release["tag_name"].removeprefix("v"),
        "released": release["published_at"],
        "release_url": release["html_url"],
        "platforms": classify_assets(release["assets"]),
    }
