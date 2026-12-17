---
title: Node auto-update
layout: default
parent: Design Intent
nav_order: 12
---

# Node auto-update

{: .note }
**Draft.** Nothing here is built yet.

## Why

Updating a node means logging in and running a script. Some nodes cannot be
logged in to by the person who wants to update them, so they stay behind. The
script also has no way back when the new version does not work.

## Goals

- Publishing a release is all a maintainer does. Nodes that opted in install it
  by themselves.
- A release that does not work on a node is undone by that node.
- Nobody can make a node install something the maintainer did not sign, also not
  with control of GitHub, PyPI or Docker Hub.
- Works for both ways a node is installed: native Ubuntu and Docker Compose.
- Anybody who runs a node can turn it on. It is off unless they do.

## Not goals

- Updating Ubuntu, Docker, Caddy, `node.env`, the systemd unit or `compose.yml`.
  A release that needs one of those is marked as manual, and nodes skip it.
- Updating the updater. That needs a login, on purpose: it is the part that
  decides what to trust.
- Clusters. Updating several nodes of one cluster in order is a later step.
- Any way to reach into a node from outside.

## Approaches

1. **The node asks for releases (picked).** A timer on the node looks for a
   signed release and installs it. Nothing new listens on the network, and no
   key that can control a node exists anywhere else. Updates arrive within
   hours, not at once.
2. **A maintainer pushes to the nodes.** Full control over when. Whoever gets
   the push key controls every node, and every operator has to let it in.
3. **An existing tool such as Watchtower.** Little to build, but it covers only
   Docker, follows a tag instead of a signature, and does not go back when a
   release is broken.

## How a release looks

Two files on `main`:

- `deploy/release/node.json`
- `deploy/release/node.json.sig`, an SSH signature made with
  `ssh-keygen -Y sign -n dnsmesh-node-release`

```json
{
  "version": "0.8.0",
  "issued": "2026-12-20T18:00:00Z",
  "manual": false,
  "wheel": { "url": "https://files.pythonhosted.org/...", "sha256": "..." },
  "lock": { "url": "https://raw.githubusercontent.com/.../<commit>/requirements.lock", "sha256": "..." },
  "image": "ovalenzuela/dnsmesh-node@sha256:..."
}
```

The signature covers the bytes of `node.json`. Everything the node installs is
named in there by its hash, so it does not matter where it is downloaded from.
The packages in `requirements.lock` have their own hashes.

Nodes keep the public keys they trust in a file only root can write. There are
two keys: one for daily use, and a spare that is kept offline in case the first
is lost or stolen. Taking a stolen key off a node needs a login.

## Making a release

1. Bump the version and merge, as today.
2. Push the `sdk-v` and `image-v` tags, as today. CI publishes the wheel and the
   image.
3. Run `scripts/release/sign-node-release.sh 0.8.0` on the maintainer's
   computer. It downloads the wheel and the image, checks that the `dmp` code in
   both is the same as in the git tag, writes `node.json` and signs it. The key
   has a passphrase, so a person has to be there.
4. Merge the two files. That is the moment nodes start to see it.

Step 3 is what makes a break-in at GitHub or PyPI not enough. The check covers
our code. It does not cover the base image or the Python packages, which are
pinned by hash in the repository.

CI checks on every pull request that `node.json` has a good signature.

## What the node does

`dnsmesh-node-update` is one Python file that uses only the standard library and
`ssh-keygen`. A systemd timer runs it as root every hour, at a random minute.
Only one runs at a time.

1. Download `node.json` and its signature. Check the signature against the
   trusted keys before reading anything else in it.
2. Stop here, without an error, unless all of this is true:
   - the version is newer than the one installed,
   - it did not fail on this node before,
   - it is not marked as manual,
   - `issued` is at least `DELAY_HOURS` ago.
3. Get everything ready while the old version keeps running, and check the
   hashes. Native: a new virtualenv in `/opt/dnsmesh/releases/<version>`, with
   `pip install --require-hashes` from the lock and the wheel without
   dependencies. Docker: `docker pull` by digest.
4. Stop the node and copy its databases.
5. Switch and start. Native: `/opt/dnsmesh/venv` is a link, and it now points at
   the new folder. Docker: `DMP_IMAGE` in `.env` names the new digest.
6. Check for two minutes that the node is healthy.
7. Healthy: note it, and remove releases older than the previous one.
   Not healthy: go back.

**Healthy** means the process did not restart, `/health` says ok, and the node
answers a DNS question for its own zone over UDP and over TCP, all the way
through the two minutes.

**Going back** switches to the old version with the database as it is now. If
the old version does not get healthy with it, the copy from step 4 is put back.
This is needed because older code refuses a database that newer code has
upgraded. It loses what was published in those minutes, so it is the second
choice. The version is then noted as failed on this node and not tried again. A
newer one is.

**If the power goes out in the middle,** a file written before step 4 says what
was going on. The next run sees it and goes back first.

## Settings

`/etc/dnsmesh/update.conf`, or `/opt/dnsmesh/update.conf` with Docker:

| Setting | Default | Meaning |
|---|---|---|
| `ENABLED` | `0` | Set to 1 by the setup script |
| `DELAY_HOURS` | `24` | How long to wait after `issued` |

One node is set to 0 hours and goes first. `dnsmesh.pro` is a good one, because
few people use it. The rest follow a day later. To stop a bad release in that
day, put the previous `node.json` and its signature back on `main`: nodes that
did not install it yet see nothing newer.

## Seeing what happened

Nodes already publish the version they run in their signed heartbeat record. A
scheduled workflow reads it for `dnsmesh.io`, `dnsmesh.de` and `dnsmesh.pro`,
and opens an issue when one of them is still behind two days after `issued`, or
does not answer. It uses the existing `report-ci-failure` action.

On the node, `journalctl -u dnsmesh-node-update` has the whole story, and
`dnsmesh-node-update --status` prints the last result.

## Turning it on

`deploy/auto-update/setup.sh`, run once as root. It finds out which kind of
install it is, puts the script, the trusted keys and the timer in place, and
turns `/opt/dnsmesh/venv` into a link. With Docker it also moves the image name
in `compose.yml` to `${DMP_IMAGE:-...}`. Then it runs a check that changes
nothing. Run with `--remove` it takes all of that away and leaves the node as it
is.

The two existing `upgrade.sh` scripts keep working next to it.

## What can still go wrong

- A signed release with a mistake in it that still passes the health check
  reaches every node. The day between the first node and the rest is for that.
- Whoever controls GitHub can hide a release from nodes. They then stay on the
  old version, and the scheduled workflow is what notices, so it can be hidden
  from too. They cannot make a node install anything.
- A node is down for some seconds during the switch, and for about two to three
  minutes when a release does not start.

## Tests

- Signature: good, bad, wrong key, spare key, changed file, missing file.
- Every reason to stop in step 2.
- A full native update and a full Docker update in CI: one that works, one that
  does not start, one that starts and then stops answering, and one that
  upgrades the database and then fails.
- Power loss at each step, by killing the script there.

## Order of work

1. The updater and the setup script, with tests.
2. The signing script and the CI check.
3. The scheduled workflow.
4. Release 0.8.0. Turn it on by hand on `dnsmesh.pro`, then on the other two.
5. Release 0.8.1 as the first one that arrives by itself.
