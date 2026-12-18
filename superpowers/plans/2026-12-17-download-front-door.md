# Download Front Door Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give dnsmeshprotocol.org a download front door whose links are regenerated each build, plus a Developers entrance, so a visitor can install the app in one click and a developer still finds the SDK.

**Architecture:** A Python script asks the GitHub API for the latest `dnsmesh-app` release and writes `docs/_data/downloads.yml`. `pages.yml` runs it best-effort before Jekyll, exactly as it already runs the directory aggregator. A new `docs/download.md` renders buttons from that data in the landing page's own look, falling back to the committed copy and then to a plain releases link. The landing page is re-sequenced so the download is its hero.

**Tech Stack:** Python 3.10+ (stdlib `urllib` only, matching `directory_aggregator.py`), Jekyll + Just the Docs remote theme, GitHub Actions.

**Spec:** `superpowers/specs/2026-12-17-download-front-door-design.md`

## Global Constraints

- Asset URLs must be read from the API at build time. `releases/latest/download/<version-less name>` returns **404**; only the exact versioned filename resolves. Never hardcode an asset URL in a page.
- Source repo for app installers: `oscarvalenzuelab/dnsmesh-app`. The CLI binary release is a separate repo, `oscarvalenzuelab/DNSMeshProtocol`, tag series `cli-v*`.
- `docs/protocol/**` is out of scope. Do not reword it.
- Do not edit anything in the `dnsmesh-app` repository, including release asset names.
- No AI or tool attribution in any commit message, PR body, page or code comment.
- Plans and specs live **outside** `docs/`. `docs/_config.yml`'s `exclude` list does not cover them, so anything under `docs/` is published to the live site.
- `publish-image.yml` triggers on **any** push to `main` with no path filter, so never commit a generated file back from a workflow: it republishes `dnsmesh-node:latest` to Docker Hub.
- `docs/_config.yml`'s `description` is out of scope. `jekyll-seo-tag` puts it in every page's meta description and `og:` tags.
- Nothing in CI builds this site. Verification is by fetching the deployed page and checking status codes, never by a green tick.

## Review Focus

Five things the spec implies that no task's happy path exercises:

1. **The API call fails or is rate-limited.** The page must still render usable buttons from the committed `downloads.yml`, not empty ones. *Test in Task 4.*
2. **A release is missing a platform** because one build job failed. The page must omit that button rather than render a dead link. *Test in Task 1.*
3. **An asset name the classifier does not recognise** (the Android asset is already `app-universal-release-debug-signed.apk`). Unknown assets must be ignored, never guessed at, and must not raise. *Test in Task 1.*
4. **Mac Intel vs Apple Silicon.** The release ships both `_x64.dmg` and `_aarch64.dmg`; a visitor who picks wrong gets an app that will not run. Labels must name the chip, not the file. *Test in Task 1.*
5. **A prerelease becomes newest, or every asset gets renamed.** `/releases/latest` excludes prereleases, so the page can silently freeze on an older build. A single missing platform is tolerated by design; a wholesale rename must not be. The script exits non-zero when fewer than four of the seven expected platforms resolve. *Test in Task 2.*

Accepted and deliberately untested: GitHub keeps old assets forever, so a failed refresh serves the previous version with every link returning 200. No status check can see it. The page displays its version and build date so a reader can. Oscar's call, 2026-12-17.

---

### Task 1: Classify release assets into platform entries

**Files:**
- Create: `scripts/fetch_release_assets.py`
- Test: `tests/test_fetch_release_assets.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `classify_assets(assets: list[dict]) -> list[dict]` — pure, no network. Each returned entry has keys `id`, `label`, `filename`, `url`, `size_mb` (int). Order is the display order. Also `build_payload(release: dict) -> dict` returning `{"version": str, "released": str, "release_url": str, "platforms": list[dict]}`.

The platform table, which the labels and ids are fixed to:

| id | label | matches asset name |
|---|---|---|
| `macos-arm64` | `Mac — Apple Silicon` | `*_aarch64.dmg` |
| `macos-x64` | `Mac — Intel` | `*_x64.dmg` |
| `windows-x64` | `Windows` | `*_x64-setup.exe` |
| `linux-deb-amd64` | `Linux — Debian / Ubuntu` | `*_amd64.deb` |
| `linux-rpm-x86_64` | `Linux — Fedora / RHEL` | `*.x86_64.rpm` |
| `linux-appimage-amd64` | `Linux — AppImage` | `*_amd64.AppImage` |
| `android` | `Android — sideload APK` | `*.apk` |

ARM Linux assets exist (`arm64.deb`, `aarch64.rpm`, `aarch64.AppImage`) and are deliberately **not** offered on the page; they stay reachable via the releases link.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_fetch_release_assets.py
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_fetch_release_assets.py -v`
Expected: FAIL — `ImportError` / cannot import `classify_assets`

- [ ] **Step 3: Implement `classify_assets` and `build_payload` in `scripts/fetch_release_assets.py`**

Drive both from a single module-level table of `(id, label, matcher)` in display order, so the order in the table is the order on the page and the two functions cannot disagree. Match on the asset name's suffix; an asset matching no row is skipped. `build_payload` strips a leading `v` from `tag_name`. Size is `size // 1048576`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_fetch_release_assets.py -v`
Expected: PASS, 7 passed

- [ ] **Step 5: Commit**

```bash
git add scripts/fetch_release_assets.py tests/test_fetch_release_assets.py
git commit -m "Classify dnsmesh-app release assets into platform download entries"
```

---

### Task 2: Fetch the release and write the data file

**Files:**
- Modify: `scripts/fetch_release_assets.py`
- Modify: `tests/test_fetch_release_assets.py`
- Create: `docs/_data/downloads.yml`

**Interfaces:**
- Consumes: `build_payload` from Task 1.
- Produces: a CLI — `python scripts/fetch_release_assets.py --out docs/_data/downloads.yml` — and `write_payload(payload: dict, out: Path) -> None`. Exit status 0 on success, non-zero when the release could not be read, leaving the output file untouched.

- [ ] **Step 1: Write the failing tests**

```python
def test_write_payload_is_valid_yaml_round_trip(tmp_path):
    out = tmp_path / "downloads.yml"
    payload = build_payload({...REAL_ASSETS fixture as in Task 1...})
    write_payload(payload, out)
    import yaml
    assert yaml.safe_load(out.read_text())["platforms"][0]["id"] == "macos-arm64"

def test_failed_fetch_leaves_existing_file_untouched(tmp_path, monkeypatch):
    out = tmp_path / "downloads.yml"
    out.write_text("version: old\n")
    monkeypatch.setattr(mod, "fetch_latest_release", _raise_urlerror)
    assert mod.main(["--out", str(out)]) != 0
    assert out.read_text() == "version: old\n"

def test_wholesale_rename_fails_loudly(tmp_path, monkeypatch):
    # Every asset renamed: 0 of 7 slots resolve. A silent empty page is the
    # failure this guard exists to prevent.
    renamed = [dict(a, name="renamed-" + str(i)) for i, a in enumerate(REAL_ASSETS)]
    monkeypatch.setattr(mod, "fetch_latest_release",
                        lambda repo: {"tag_name": "v9.9.9", "published_at": "x",
                                      "html_url": "y", "assets": renamed})
    out = tmp_path / "downloads.yml"
    assert mod.main(["--out", str(out)]) != 0
    assert not out.exists()

def test_one_missing_platform_is_tolerated(tmp_path, monkeypatch):
    # 6 of 7 is a failed build job, not a rename. The page omits that button.
    kept = [a for a in REAL_ASSETS if "x64-setup.exe" not in a["name"]]
    monkeypatch.setattr(mod, "fetch_latest_release",
                        lambda repo: {"tag_name": "v0.1.0-alpha.14", "published_at": "x",
                                      "html_url": "y", "assets": kept})
    out = tmp_path / "downloads.yml"
    assert mod.main(["--out", str(out)]) == 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/test_fetch_release_assets.py -v`
Expected: FAIL — `write_payload` / `main` not defined

- [ ] **Step 3: Implement `fetch_latest_release(repo: str) -> dict`, `write_payload`, and `main(argv) -> int`**

`fetch_latest_release` GETs `https://api.github.com/repos/<repo>/releases/latest` with `urllib.request`, a generic `User-Agent`, and `GITHUB_TOKEN` as a bearer token when the environment sets one. Default repo `oscarvalenzuelab/dnsmesh-app`. `main` writes only after a successful parse, so a failure cannot truncate the committed fallback, and returns non-zero without writing when fewer than `MIN_PLATFORMS = 4` of the seven slots resolve. Emit YAML by hand with `json.dumps` on each scalar — YAML is a JSON superset, and this keeps the stdlib-only constraint that `directory_aggregator.py` follows.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_fetch_release_assets.py -v`
Expected: PASS, 11 passed

- [ ] **Step 5: Generate the committed fallback and check it in**

Run: `python scripts/fetch_release_assets.py --out docs/_data/downloads.yml`
Expected: file contains `version: "0.1.0-alpha.14"` and seven `platforms` entries.

- [ ] **Step 6: Commit**

```bash
git add scripts/fetch_release_assets.py tests/test_fetch_release_assets.py docs/_data/downloads.yml
git commit -m "Fetch the latest app release and write it as Jekyll site data"
```

---

### Task 3: The download page, in the landing page's look

**Files:**
- Create: `docs/_includes/site-style.html`
- Create: `docs/_layouts/marketing.html`
- Modify: `docs/_layouts/landing.html`
- Create: `docs/download.md`
- Modify: `docs/guide/clients.md`

**Interfaces:**
- Consumes: `site.data.downloads` from Task 2.
- Produces: the page at `/download`, and a `marketing` layout later pages can use.

The download page must match the landing page a visitor just left, not the Just
the Docs theme. `landing.html` carries ~200 lines of inline `<style>`; two
layouts must not each own a copy.

Note the page keeps `nav_order: 2` and so still appears in the theme's sidebar on
docs pages, while rendering without one itself. That is intended.

Renumbering the parentless pages is part of this task — *How It Works* and
*Overview* both sit at 2 today, *Deployment* and *Protocol* both at 5. Target:
`Home 1, Download 2, How It Works 3, Overview 4, Getting Started 5, User Guide 6,
Deployment 7, Protocol 8`.

- [ ] **Step 1: Extract the shared CSS**

Move the `<style>` block from `docs/_layouts/landing.html` into
`docs/_includes/site-style.html` verbatim, and `{% include site-style.html %}` it
back. Nothing should change visually.

- [ ] **Step 2: Verify the landing page is byte-identical after the extraction**

Build is not available locally, so compare the rendered CSS instead:

Run: `grep -c . docs/_includes/site-style.html`
Expected: matches the line count of the block removed from `landing.html`
(`git diff --numstat docs/_layouts/landing.html` shows the deletion count).

- [ ] **Step 3: Add `docs/_layouts/marketing.html`**

The same `<head>`, `{% seo %}`, `{% include site-style.html %}`, header nav and
footer as `landing.html`, with `{{ content }}` where the landing page has its
sections. `landing.html` stays as it is — it owns the hero, the mesh map and the
feature sections, which `/download` does not want.

- [ ] **Step 4: Write `docs/download.md` with `layout: marketing`**

One button per entry in `site.data.downloads.platforms`, labelled `{{ p.label }}`
with `{{ p.size_mb }} MB` beside it. `version` and `released` shown once above
them — this is the only thing that makes a stale page visible, so it is not
decoration.

Guard with `{% if site.data.downloads.platforms %}`; the `{% else %}` branch
links `https://github.com/oscarvalenzuelab/dnsmesh-app/releases/latest` as a
plain sentence.

Above the buttons, in plain words rather than the theme's warning callout: early
software; macOS and Windows will warn it is unsigned, because it is; what to
click to get past that; don't trust it with anything that matters yet.

The `android` entry carries its own extra caveat beside it, which the desktop
buttons do not have: experimental, may not work on your phone, and signed with
Android's debug key. Link `docs/guide/clients.md` for the per-platform detail.

- [ ] **Step 5: Fix the filenames `clients.md` promises**

Its platform table offers `.app.tar.gz` for macOS and `.msi` for Windows, and the
Windows section says *"Download the `.msi` (preferred)"*. Neither asset exists.
Replace with the real set: macOS `.dmg`, Windows `.exe` installer. Verify against
the live release rather than against this plan:

Run: `gh release view --repo oscarvalenzuelab/dnsmesh-app --json assets --jq '.assets[].name'`

- [ ] **Step 6: Verify no promise is unmet**

Run: `grep -o 'msi\|app\.tar\.gz' docs/guide/clients.md`
Expected: no output.

- [ ] **Step 7: Commit**

```bash
git add docs/_includes/site-style.html docs/_layouts/marketing.html docs/_layouts/landing.html docs/download.md docs/guide/clients.md docs/index.md docs/how-it-works.md docs/overview.md docs/getting-started.md docs/guide/index.md docs/deployment/index.md docs/protocol/index.md
git commit -m "Add a download page in the site's own look and correct the installer formats the docs promise"
```

---

### Task 4: Wire the refresh into the Pages build

**Files:**
- Modify: `.github/workflows/pages.yml:65-72`

**Interfaces:**
- Consumes: `scripts/fetch_release_assets.py` from Task 2.
- Produces: a refreshed `docs/_data/downloads.yml` in the build tree.

- [ ] **Step 1: Add the step**

Immediately after `Refresh directory feed`, add `Refresh download links`: `continue-on-error: true`, running the script with `--out docs/_data/downloads.yml`, with `GITHUB_TOKEN: ${{ github.token }}` in `env` so the API call is authenticated and not subject to the anonymous rate limit. Mirror the comment block above the aggregator step: say that failure does not block the deploy and that the committed file is the last-known-good fallback.

- [ ] **Step 2: Prove the failure path degrades rather than breaks**

Run: `rm docs/_data/downloads.yml && grep -c 'releases/latest' docs/download.md`
Expected: at least 1 — the fallback branch is present in the page source.
Then: `git checkout docs/_data/downloads.yml`

- [ ] **Step 3: Confirm the workflow still parses**

Run: `python -c "import yaml,sys; yaml.safe_load(open('.github/workflows/pages.yml')); print('ok')"`
Expected: `ok`

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/pages.yml
git commit -m "Refresh the download links on every Pages build"
```

---

### Task 5: Rewire the landing page and soften the entry pages

**Files:**
- Modify: `docs/_layouts/landing.html:245-250` (header nav), and the hero call-to-action block
- Modify: `docs/getting-started.md:1-40`

**Interfaces:**
- Consumes: the `/download` page from Task 3.
- Produces: nothing other tasks read.

- [ ] **Step 1: Re-sequence the hero**

Today the hero's `<h1>` is *"Private messaging with no server to block."* followed
by a paragraph opening *"DNS Mesh carries end-to-end encrypted messages inside
ordinary DNS records."* Goal 1 is a visitor getting the app without reading about
DNS, so a button swap alone does not deliver it.

Keep the `<h1>`. Replace the DNS paragraph with one or two plain sentences about
what the app does for the reader, and make **Download** the `btn-primary`
pointing at `{{ site.baseurl }}/download`. *See how it works* stays as the ghost
button. *Get started* leaves the hero.

Move the DNS explanation down — it becomes the lead of the first feature section
below the fold, where a curious reader meets it after they know what the thing
is. Do not delete it; it is the differentiator, just not the opening line.

Header nav: add `Download` and `Developers`. *Developers* points at
`{{ site.baseurl }}/protocol`.

- [ ] **Step 2: Give getting-started a fork at the top**

It currently opens *"End-to-end in seven steps: install the CLI…"*, which assumes the reader wants a terminal. Replace the opening with two plain sentences that fork: most people want the app, here is the download page; this page is the command-line route. Keep every existing step below unchanged — the CLI walkthrough is correct and is not in scope to reword.

- [ ] **Step 3: Verify every internal link still resolves**

Run: `grep -oE 'href="\{\{ site.baseurl \}\}/[a-z-]*"' docs/_layouts/landing.html | sort -u`
Expected: every path has a page — `/`, `/download`, `/how-it-works`, `/overview`, `/deployment`, `/getting-started`, `/protocol`.

- [ ] **Step 4: Commit**

```bash
git add docs/_layouts/landing.html docs/getting-started.md
git commit -m "Lead the landing page with the download and add a developers entrance"
```

---

### Task 6: Verify on the deployed site

**Files:** none.

Nothing in CI builds this site, so this task is the only real test of the work.

- [ ] **Step 1: After merge, wait for the `pages` run to complete**

Run: `gh run list --repo oscarvalenzuelab/DNSMeshProtocol --workflow pages.yml --limit 3 --json databaseId,headSha,status,conclusion`
Expected: a run whose `headSha` is the merge commit, `completed/success`, both `build` and `deploy` jobs green.

- [ ] **Step 2: Check every download URL on the live page**

Fetch `https://dnsmeshprotocol.org/download` and request each `href` pointing at `github.com`, following redirects.
Expected: every one returns 200, and the count equals the number of `platforms` entries in the data file.

- [ ] **Step 3: Check the version on the page matches the live release**

Run: `gh release view --repo oscarvalenzuelab/dnsmesh-app --json tagName --jq .tagName`
Expected: the page's displayed version is that tag with any leading `v` removed.

- [ ] **Step 4: Check every internal link on the landing page**

Expected: all 200. `/source` regressed this way once already.
