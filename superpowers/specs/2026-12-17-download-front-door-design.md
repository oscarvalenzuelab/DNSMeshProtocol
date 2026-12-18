# A download front door for dnsmeshprotocol.org

Date: 2026-12-17
Status: approved 2026-12-17, after builder review

## Intent, and why

The site has no download. Not a broken one — none. The landing page never uses
the word, and its only call to action, **Get started**, opens a page whose first
instruction is `pip install dnsmesh`.

Meanwhile the app exists and ships well. The latest `dnsmesh-app` release
(`v0.1.0-alpha.14`, 2026-12-17) carries ten installers covering macOS on both
architectures, Windows, Linux as `.deb`/`.rpm`/`.AppImage` on two
architectures, and Android.

**Downloads across all ten assets: one.**

The page that explains them is good and is three clicks deep, under
*User Guide → Clients*. Nothing on the way in points at it.

Oscar's framing, 2026-12-17: the front page is for *someone who wants to try the
app*, with a separate **Developers** entrance for the SDK, library and protocol
material.

## Goals

- A person who lands on the home page can get the app for their own machine in
  one click, without reading about DNS.
- A developer still finds the SDK, CLI and protocol spec quickly, via a door
  labelled for them.
- Download links cannot rot. They keep working across releases with nobody
  editing a page.
- The alpha and code-signing warnings stay in front of the person *before* they
  install, in plain words.

## Non-goals

- Rewriting the protocol specifications. They are technical because their
  readers want them technical; `docs/protocol/**` is out of scope.
- Changing anything in the `dnsmesh-app` repository, including how it names its
  release assets.
- App-store or package-manager distribution.
- Hiding the CLI. It is the mature surface and stays first-class, just not the
  first thing a non-technical visitor meets.

## Anti-goals

Things that would make this a failure even if it shipped:

- A download button that 404s, or that silently serves an old version.
- A friendly front page that gets somebody to install an unsigned alpha without
  realising what it is. The warning is not fine print to be smoothed away.
- A plain-language pass that drains precision out of pages developers rely on.

## Constraints

**Measured, 2026-12-17 — stable asset URLs do not exist here.** GitHub's
`releases/latest/download/<name>` requires the exact filename, and every asset
name embeds the version:

```
releases/latest/download/DNSMesh.dmg                      -> 404
releases/latest/download/DNSMesh_x64.dmg                  -> 404
releases/latest/download/DNSMesh_0.1.0-alpha.14_x64.dmg   -> 200
```

So any link hardcoded into a page breaks on the next release. This is the
constraint the whole design turns on.

**The docs currently name files that do not exist.** `docs/guide/clients.md`
tells Windows users to download the `.msi` — *"preferred"* — and offers
`.app.tar.gz` for macOS. Neither is in the release. Verified against the asset
list; both match zero assets. Someone following the current instructions looks
for a file that is not there.

**Nothing in CI builds this site.** `pages.yml` triggers on push to `main`, a
30-minute cron and dispatch — not `pull_request`. A broken link or a failed
build cannot fail a check, and the first real build is the one that deploys. Any
work here is verified by fetching the rendered page, not by a green tick.

**The Android asset is named `app-universal-release-debug-signed.apk`.** Renaming
it lives in the other repository and is out of scope, so the download page must
present it under its own plain label rather than its filename.

**A stale page cannot be caught by a status check.** GitHub keeps old release
assets forever, so a failed refresh leaves every button returning **200 while
advertising the previous version**. Checking status codes on the live page goes
green on exactly that failure. Staleness has to be made visible to the reader
instead; it cannot be tested for by fetching.

**`publish-image.yml` triggers on any push to `main` with no path filter.** So a
commit-back to refresh the data file — bot or human — rebuilds and republishes
`dnsmesh-node:latest` to Docker Hub. The historical `chore(directory): refresh
feed` commits did exactly that. This rules out keeping the committed fallback
fresh automatically.

**`/releases/latest` excludes prereleases.** The measured 200 above holds only
because `v0.1.0-alpha.14` has `prerelease: false`. One checkbox in `dnsmesh-app`
— a repository these non-goals put out of scope — would silently freeze the
front door on an older build.

**Two nav_order collisions already exist** in `docs/`: *How It Works* and
*Overview* both sit at 2, *Deployment* and *Protocol* both at 5. Any nav change
has to resolve these rather than add a third.

## Approaches

**A — Generate the links at build time. Chosen.**

`pages.yml` already runs a build step before Jekyll. Add a step that asks the
GitHub API for the latest `dnsmesh-app` release and writes the real asset URLs
into a Jekyll data file; `/download` renders its buttons from that file.

The workflow already uses exactly this shape for the node directory: a
best-effort refresh with `continue-on-error: true`, falling back to a committed
last-known-good copy. The same pattern applies without inventing anything.

Trades off: a little workflow wiring, and the page is as fresh as the last build
— at most 30 minutes behind a release, which is immaterial for an alpha.

**B — Link the releases page, per platform.** Rejected. Nothing to wire and
nothing to break, but it moves the problem one click later: the visitor still
lands on a list of ten files, one of them called
`app-universal-release-debug-signed.apk`, and has to work out which is theirs.
That *is* the problem being fixed.

**C — Rename the release assets to stable names.** Rejected. It would give
permanently stable URLs and the cleanest result, but it means editing five
release workflows in `dnsmesh-app`, a different repository, and changing what
every release looks like. More blast radius than the problem needs.

## What was decided

**Two front doors.** The landing page's primary action becomes **Download**. A
second, clearly-labelled **Developers** entrance leads to the SDK, the CLI and
the protocol material.

**The landing page gets re-sequenced, not just re-buttoned.** Oscar's call after
review. Its hero currently opens with *"carries end-to-end encrypted messages
inside ordinary DNS records"*, and goal 1 is someone getting the app without
reading about DNS. The download becomes the hero; the DNS explanation moves
below it. This is a real edit to a 549-line bespoke layout, not a copy pass.

**`_config.yml`'s `description` stays as it is.** Not asked for, and
`jekyll-seo-tag` puts that string in the meta description and `og:` tags of
every page — changing it rewrites the site's search snippets. Builder's call,
overridable.

**A new top-level `/download` page, in the marketing look.** Oscar's call after
review: it must match the landing page a visitor just arrived from, rather than
dropping them into the docs theme's sidebar and dark colour scheme. One button
per platform, labelled by what the visitor has ("Mac — Apple Silicon",
"Windows") rather than by file extension. Architecture is named where it matters
because the release ships both and guessing wrong gives an app that will not
run.

**Android is on the front door, with its own caveat.** Oscar's call after review,
against the alternative of hiding it behind an "other platforms" link. The asset
is signed with Android's debug keystore, whose private key is public, and
`guide/clients.md` records that port-53 traffic inside Android's network sandbox
is still being validated. So its button carries a caveat the desktop ones do not:
experimental, may not work on your phone, debug-signed.

**The warning sits with the buttons, not below the fold.** In plain words: this
is early software, macOS and Windows will warn that it is unsigned because it
is, here is what to click, and don't trust it with anything that matters yet.

**Links come from a generated data file,** refreshed each build, with the last
good copy committed so a failed API call degrades to a slightly stale page
rather than an empty one. If the file is missing entirely, the page falls back
to the plain releases link.

**The fallback is not refreshed automatically.** Builder's call, forced by the
Docker Hub constraint above: a commit-back would republish the node image.

**Staleness is made visible, not alarmed.** Oscar's call after review. The page
shows which version it is offering and when it was built; no watcher workflow.
The accepted risk is that a silent fetch failure serves the previous release
until somebody reads the version on the page.

**The fetcher respects the `prerelease` flag** and asks `/releases/latest`,
because that flag existing is Oscar saying a build is not ready. To stop the
resulting freeze being silent, the script fails loudly when fewer than four of
the seven expected platform files resolve — so a wholesale rename is noisy even
though a single missing platform is not. Builder's call.

**The wrong filenames get fixed** in `docs/guide/clients.md`: `.msi` and
`.app.tar.gz` go, the real formats replace them.

**Plain-language pass, scoped to four pages:** the landing page, the new
download page, `getting-started.md`, and `guide/clients.md`. The protocol specs
stay technical.

**Verification is by fetching the deployed page.** Every download URL on the
live page gets its status code checked after deploy, with the limit above
understood: that check proves the links work, never that they are current.

## Left to the builder

- The exact nav tree. *Download* clearly wants `nav_order: 2`; where
  *Developers* sits, and whether it is a new landing page or a relabelled
  *Protocol*/*User Guide* grouping, is a judgement call — it must resolve the
  two existing `nav_order` collisions rather than add a third.
- Whether `getting-started.md` splits into an app path and a CLI path, or stays
  one page that forks near the top. It currently opens by assuming the CLI.
- The data file's shape and name, and whether the fetch step is inline shell or
  a small script beside `directory_aggregator.py`.
- Whether to show file size and version on each button. Probably yes for size —
  109 MB for the APK is worth warning about — but it is not load-bearing.
