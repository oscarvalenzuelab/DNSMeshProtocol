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
    {
        "name": "app-universal-release-debug-signed.apk",
        "size": 114819072,
        "browser_download_url": "https://example.test/apk",
    },
    {
        "name": "DNSMesh-0.1.0-alpha.14-1.aarch64.rpm",
        "size": 11534336,
        "browser_download_url": "https://example.test/rpm-arm",
    },
    {
        "name": "DNSMesh-0.1.0-alpha.14-1.x86_64.rpm",
        "size": 11534336,
        "browser_download_url": "https://example.test/rpm-x86",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_aarch64.AppImage",
        "size": 87031808,
        "browser_download_url": "https://example.test/appimage-arm",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_aarch64.dmg",
        "size": 12582912,
        "browser_download_url": "https://example.test/dmg-arm",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_amd64.AppImage",
        "size": 89128960,
        "browser_download_url": "https://example.test/appimage-amd",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_amd64.deb",
        "size": 11534336,
        "browser_download_url": "https://example.test/deb-amd",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_arm64.deb",
        "size": 11534336,
        "browser_download_url": "https://example.test/deb-arm",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_x64-setup.exe",
        "size": 6291456,
        "browser_download_url": "https://example.test/exe",
    },
    {
        "name": "DNSMesh_0.1.0-alpha.14_x64.dmg",
        "size": 12582912,
        "browser_download_url": "https://example.test/dmg-x64",
    },
]

SBOM = {
    "name": "sbom.spdx.json",
    "size": 1024,
    "browser_download_url": "https://example.test/sbom",
}


def _is_arm(asset):
    return "aarch64" in asset["name"] or "arm64" in asset["name"]


# A guard only bites when the wrong candidate comes first, so every guard
# test runs over both orders: the natural one and one with ARM assets first.
ARM_FIRST = [a for a in REAL_ASSETS if _is_arm(a)] + [
    a for a in REAL_ASSETS if not _is_arm(a)
]
ORDERS = [REAL_ASSETS, ARM_FIRST]


def test_classifies_every_offered_platform():
    out = classify_assets(REAL_ASSETS)
    assert [e["id"] for e in out] == [
        "macos-arm64",
        "macos-x64",
        "windows-x64",
        "linux-deb-amd64",
        "linux-rpm-x86_64",
        "linux-appimage-amd64",
        "android",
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
    payload = build_payload(
        {
            "tag_name": "v0.1.0-alpha.14",
            "published_at": "2026-12-17T07:46:05Z",
            "html_url": "https://example.test/releases/tag/v0.1.0-alpha.14",
            "assets": REAL_ASSETS,
        }
    )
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
    assert (
        out["linux-appimage-amd64"]["filename"]
        == "DNSMesh_0.1.0-alpha.14_amd64.AppImage"
    )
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


# --- writing the data file and the command line -----------------------------

import json
import urllib.error

import yaml

write_payload = fetch.write_payload


def _release(assets, tag="v0.1.0-alpha.14"):
    return {
        "tag_name": tag,
        "published_at": "2026-12-01T00:00:00Z",
        "html_url": "https://example.test/release",
        "assets": assets,
    }


def _serve(monkeypatch, release):
    monkeypatch.setattr(fetch, "fetch_latest_release", lambda repo: release)


def _raise_urlerror(repo):
    raise urllib.error.URLError("offline")


def test_write_payload_is_valid_yaml_round_trip(tmp_path):
    out = tmp_path / "downloads.yml"
    payload = build_payload(_release(REAL_ASSETS))
    write_payload(payload, out)
    # Whole-payload equality: a dropped or mangled field fails, not just the first id.
    assert yaml.safe_load(out.read_text()) == payload
    assert yaml.safe_load(out.read_text())["platforms"][0]["id"] == "macos-arm64"


def test_write_payload_survives_hostile_scalars(tmp_path):
    out = tmp_path / "downloads.yml"
    payload = {
        "version": "1: 2 # x",
        "released": 'a"b\\c\nd',
        "release_url": "https://e.test/?a=b&c=d",
        "platforms": [
            {
                "id": "x",
                "label": "Mac — Intel",
                "filename": "f",
                "url": "u",
                "size_mb": 3,
            }
        ],
    }
    write_payload(payload, out)
    assert yaml.safe_load(out.read_text()) == payload


def test_write_payload_keeps_astral_characters_parseable(tmp_path):
    # An emoji is outside the BMP. json.dumps would escape it as a surrogate
    # pair, which libyaml rejects, so the text must carry the character itself.
    out = tmp_path / "downloads.yml"
    payload = {
        "version": "1.0 \U0001f680",
        "released": None,
        "release_url": "https://e.test/",
        "platforms": [
            {
                "id": "x",
                "label": "Mac \U0001f34e",
                "filename": "DNSMesh_\U0001f34e.dmg",
                "url": "u",
                "size_mb": 3,
            }
        ],
    }
    write_payload(payload, out)
    text = out.read_text(encoding="utf-8")
    assert "\\ud83" not in text.lower()
    assert yaml.safe_load(text) == payload


def test_failed_fetch_leaves_existing_file_untouched(tmp_path, monkeypatch):
    out = tmp_path / "downloads.yml"
    out.write_text("version: old\n")
    monkeypatch.setattr(fetch, "fetch_latest_release", _raise_urlerror)
    assert fetch.main(["--out", str(out)]) != 0
    assert out.read_text() == "version: old\n"


def test_unparseable_release_leaves_existing_file_untouched(tmp_path, monkeypatch):
    out = tmp_path / "downloads.yml"
    out.write_text("version: old\n")
    _serve(monkeypatch, {"assets": []})  # no tag_name
    assert fetch.main(["--out", str(out)]) != 0
    assert out.read_text() == "version: old\n"


def test_wholesale_rename_fails_loudly(tmp_path, monkeypatch):
    # Every asset renamed: 0 of 7 slots resolve. A silent empty page is the
    # failure this guard exists to prevent.
    renamed = [dict(a, name="renamed-" + str(i)) for i, a in enumerate(REAL_ASSETS)]
    _serve(monkeypatch, _release(renamed, "v9.9.9"))
    out = tmp_path / "downloads.yml"
    out.write_text("version: old\n")
    assert fetch.main(["--out", str(out)]) != 0
    assert out.read_text() == "version: old\n"


def test_one_missing_platform_is_tolerated(tmp_path, monkeypatch):
    # 6 of 7 is a failed build job, not a rename. The page omits that button.
    kept = [a for a in REAL_ASSETS if "x64-setup.exe" not in a["name"]]
    _serve(monkeypatch, _release(kept))
    out = tmp_path / "downloads.yml"
    assert fetch.main(["--out", str(out)]) == 0
    ids = [p["id"] for p in yaml.safe_load(out.read_text())["platforms"]]
    assert "windows-x64" not in ids
    assert len(ids) == len(fetch.PLATFORMS) - 1


def _first_n_platforms(n):
    """REAL_ASSETS reduced to the assets of exactly n platform slots."""
    ids = [p[0] for p in fetch.PLATFORMS][:n]
    keep = {e["filename"] for e in classify_assets(REAL_ASSETS) if e["id"] in ids}
    return [a for a in REAL_ASSETS if a["name"] in keep]


def test_the_floor_is_four_of_seven(tmp_path, monkeypatch):
    below, at = tmp_path / "below.yml", tmp_path / "at.yml"
    _serve(monkeypatch, _release(_first_n_platforms(fetch.MIN_PLATFORMS - 1)))
    assert fetch.main(["--out", str(below)]) != 0
    assert not below.exists()
    _serve(monkeypatch, _release(_first_n_platforms(fetch.MIN_PLATFORMS)))
    assert fetch.main(["--out", str(at)]) == 0
    assert len(yaml.safe_load(at.read_text())["platforms"]) == fetch.MIN_PLATFORMS
    assert fetch.MIN_PLATFORMS == 4


def test_main_writes_the_release_it_was_given(tmp_path, monkeypatch):
    _serve(monkeypatch, _release(REAL_ASSETS, "v0.1.0-alpha.14"))
    out = tmp_path / "nested" / "downloads.yml"
    assert fetch.main(["--out", str(out)]) == 0
    data = yaml.safe_load(out.read_text())
    assert data["version"] == "0.1.0-alpha.14"
    assert len(data["platforms"]) == len(fetch.PLATFORMS)


def test_fetch_latest_release_request_shape(monkeypatch):
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"tag_name": "v1"}).encode()

    def fake_urlopen(req, timeout=None):
        seen["req"], seen["timeout"] = req, timeout
        return Resp()

    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("GITHUB_TOKEN", "tok123")
    assert fetch.fetch_latest_release("o/r") == {"tag_name": "v1"}
    req = seen["req"]
    assert req.full_url == "https://api.github.com/repos/o/r/releases/latest"
    assert req.get_header("Authorization") == "Bearer tok123"
    assert req.get_header("User-agent")
    assert seen["timeout"]

    monkeypatch.delenv("GITHUB_TOKEN")
    fetch.fetch_latest_release("o/r")
    assert seen["req"].get_header("Authorization") is None
