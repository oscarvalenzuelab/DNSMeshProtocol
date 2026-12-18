"""Tests for turning a release's asset list into download-page platform entries."""

import importlib
import sys
from pathlib import Path

import pytest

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

SBOM = {"name": "sbom.spdx.json", "size": 1024,
        "browser_download_url": "https://example.test/sbom"}


def _is_arm(asset):
    return "aarch64" in asset["name"] or "arm64" in asset["name"]


# A guard only bites when the wrong candidate comes first, so every guard
# test runs over both orders: the natural one and one with ARM assets first.
ARM_FIRST = ([a for a in REAL_ASSETS if _is_arm(a)]
             + [a for a in REAL_ASSETS if not _is_arm(a)])
ORDERS = [REAL_ASSETS, ARM_FIRST]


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


@pytest.mark.parametrize("sbom_first", [True, False])
def test_unknown_asset_is_ignored_without_raising(sbom_first):
    # A glob loosened to "*" would claim the sbom if it came first.
    assets = [SBOM] + REAL_ASSETS if sbom_first else REAL_ASSETS + [SBOM]
    with_sbom = classify_assets(assets)
    assert with_sbom == classify_assets(REAL_ASSETS)
    assert "sbom.spdx.json" not in [e["filename"] for e in with_sbom]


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


@pytest.mark.parametrize("assets", ORDERS, ids=["natural", "arm-first"])
def test_each_entry_points_at_its_own_asset(assets):
    out = {e["id"]: e for e in classify_assets(assets)}
    assert out["macos-arm64"]["filename"] == "DNSMesh_0.1.0-alpha.14_aarch64.dmg"
    assert out["macos-arm64"]["url"] == "https://example.test/dmg-arm"
    assert out["macos-x64"]["filename"] == "DNSMesh_0.1.0-alpha.14_x64.dmg"
    assert out["macos-x64"]["url"] == "https://example.test/dmg-x64"
    assert out["windows-x64"]["filename"] == "DNSMesh_0.1.0-alpha.14_x64-setup.exe"
    assert out["windows-x64"]["url"] == "https://example.test/exe"
    assert out["linux-deb-amd64"]["filename"] == "DNSMesh_0.1.0-alpha.14_amd64.deb"
    assert out["linux-deb-amd64"]["url"] == "https://example.test/deb-amd"
    assert out["linux-rpm-x86_64"]["filename"] == "DNSMesh-0.1.0-alpha.14-1.x86_64.rpm"
    assert out["linux-rpm-x86_64"]["url"] == "https://example.test/rpm-x86"
    assert out["linux-appimage-amd64"]["filename"] == "DNSMesh_0.1.0-alpha.14_amd64.AppImage"
    assert out["linux-appimage-amd64"]["url"] == "https://example.test/appimage-amd"
    assert out["android"]["filename"] == "app-universal-release-debug-signed.apk"
    assert out["android"]["url"] == "https://example.test/apk"


@pytest.mark.parametrize("assets", ORDERS, ids=["natural", "arm-first"])
def test_arm_linux_assets_are_never_offered(assets):
    # The ARM builds are listed in REAL_ASSETS and must stay off the page.
    arm_urls = {
        "https://example.test/rpm-arm",
        "https://example.test/appimage-arm",
        "https://example.test/deb-arm",
    }
    out = classify_assets(assets)
    offered = {e["url"] for e in out}
    assert offered.isdisjoint(arm_urls)
    for e in out:
        assert "arm64" not in e["filename"]
        assert "aarch64.rpm" not in e["filename"]
        assert "aarch64.AppImage" not in e["filename"]


def test_sizes_are_whole_megabytes_for_every_entry():
    out = {e["id"]: e["size_mb"] for e in classify_assets(REAL_ASSETS)}
    assert out["macos-arm64"] == 12
    assert out["macos-x64"] == 12
    assert out["linux-deb-amd64"] == 11
    assert out["linux-rpm-x86_64"] == 11
    assert out["linux-appimage-amd64"] == 85
