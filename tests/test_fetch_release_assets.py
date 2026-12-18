"""Tests for turning a release's asset list into download-page platform entries."""

import importlib
import sys
from pathlib import Path

SCRIPTS = Path(__file__).parent.parent / "scripts"
sys.path[:0] = [str(SCRIPTS)]
fetch = importlib.import_module("fetch_release_assets")
classify_assets = fetch.classify_assets
build_payload = fetch.build_payload

REAL_ASSETS = [  # v0.1.0-alpha.14, verbatim
    {"name": "app-universal-release-debug-signed.apk", "size": 114819072,
     "browser_download_url": "https://example.test/apk"},
    {"name": "DNSMesh-0.1.0-alpha.14-1.aarch64.rpm", "size": 11534336,
     "browser_download_url": "https://example.test/rpm-arm"},
    {"name": "DNSMesh-0.1.0-alpha.14-1.x86_64.rpm", "size": 11534336,
     "browser_download_url": "https://example.test/rpm-x86"},
    {"name": "DNSMesh_0.1.0-alpha.14_aarch64.AppImage", "size": 87031808,
     "browser_download_url": "https://example.test/appimage-arm"},
    {"name": "DNSMesh_0.1.0-alpha.14_aarch64.dmg", "size": 12582912,
     "browser_download_url": "https://example.test/dmg-arm"},
    {"name": "DNSMesh_0.1.0-alpha.14_amd64.AppImage", "size": 89128960,
     "browser_download_url": "https://example.test/appimage-amd"},
    {"name": "DNSMesh_0.1.0-alpha.14_amd64.deb", "size": 11534336,
     "browser_download_url": "https://example.test/deb-amd"},
    {"name": "DNSMesh_0.1.0-alpha.14_arm64.deb", "size": 11534336,
     "browser_download_url": "https://example.test/deb-arm"},
    {"name": "DNSMesh_0.1.0-alpha.14_x64-setup.exe", "size": 6291456,
     "browser_download_url": "https://example.test/exe"},
    {"name": "DNSMesh_0.1.0-alpha.14_x64.dmg", "size": 12582912,
     "browser_download_url": "https://example.test/dmg-x64"},
]


def test_classifies_every_offered_platform():
    out = classify_assets(REAL_ASSETS)
    assert [e["id"] for e in out] == [
        "macos-arm64", "macos-x64", "windows-x64",
        "linux-deb-amd64", "linux-rpm-x86_64",
        "linux-appimage-amd64", "android",
    ]


def test_mac_labels_name_the_chip_not_the_file():
    out = {e["id"]: e["label"] for e in classify_assets(REAL_ASSETS)}
    assert out["macos-arm64"] == "Mac — Apple Silicon"
    assert out["macos-x64"] == "Mac — Intel"


def test_missing_platform_is_omitted_not_dead():
    assets = [a for a in REAL_ASSETS if "x64-setup.exe" not in a["name"]]
    ids = [e["id"] for e in classify_assets(assets)]
    assert "windows-x64" not in ids
    assert "macos-arm64" in ids


def test_unknown_asset_is_ignored_without_raising():
    out = classify_assets(REAL_ASSETS + [
        {"name": "sbom.spdx.json", "size": 1024,
         "browser_download_url": "https://example.test/sbom"}])
    assert len(out) == 7


def test_no_assets_yields_empty_list():
    assert classify_assets([]) == []


def test_size_is_whole_megabytes():
    out = {e["id"]: e["size_mb"] for e in classify_assets(REAL_ASSETS)}
    assert out["android"] == 109
    assert out["windows-x64"] == 6


def test_payload_records_the_version_it_used():
    payload = build_payload({
        "tag_name": "v0.1.0-alpha.14",
        "published_at": "2026-12-17T07:46:05Z",
        "html_url": "https://example.test/releases/tag/v0.1.0-alpha.14",
        "assets": REAL_ASSETS,
    })
    assert payload["version"] == "0.1.0-alpha.14"
    assert payload["released"] == "2026-12-17T07:46:05Z"
    assert len(payload["platforms"]) == 7
