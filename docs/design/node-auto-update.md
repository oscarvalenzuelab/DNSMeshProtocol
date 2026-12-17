---
title: Node auto-update
layout: default
parent: Design Intent
nav_order: 12
---

# Node auto-update

{: .note }
**Draft.** No release is signed yet, so this is not in use.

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
  A release that needs one of those has to be installed by hand (`min_version`
  below).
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
  "serial": 1,
  "version": "0.8.0",
  "min_version": "0.7.5",
  "issued": "2026-12-20T18:00:00Z",
  "wheel": { "url": "https://files.pythonhosted.org/...", "sha256": "..." },
  "lock": { "url": "https://raw.githubusercontent.com/.../<commit>/requirements-node.lock", "sha256": "..." },
  "image": "ovalenzuela/dnsmesh-node@sha256:..."
}
```

The signature covers the bytes of `node.json`. Everything the node installs is
named in there by its hash, so it does not matter where it is downloaded from.
The packages in the lock have their own hashes.

- `serial` goes up by one with every file that is signed. A node remembers the
  highest one it has seen and refuses lower ones, so an old file cannot be
  played back to it.
- `min_version` is the oldest version that may go straight to this one. A
  release that needs hand work sets it to its own version, and later releases
  keep it there. A node that skipped the hand work then also skips those.
- `requirements-node.lock` is new. The present lock does not install on Ubuntu
  22.04: it is made for a newer Python than 3.10, and `dnspython` 2.9 needs
  3.11. The new one is made with `uv pip compile --universal` for 3.10 and up,
  and CI installs it on the Python versions of Ubuntu 22.04 and 24.04. On 3.10
  it has to use `dnspython` 2.8.0, which has known holes that are only fixed in
  versions for 3.11 and up. Nodes on 22.04 have that problem today too. The
  setup script says so and suggests moving to 24.04.

Nodes keep the public keys they trust in a file only root can write. There are
two keys: one for daily use, and a spare that is kept offline in case the first
is lost or stolen. Taking a stolen key off a node needs a login.

## Making a release

1. Bump the version and merge, as today.
2. Push the `sdk-v` and `image-v` tags, as today. CI publishes the wheel and an
   image.
3. Run `scripts/release/sign_node_release.py 0.8.0 --min-version 0.7.5` on the maintainer's
   computer. It checks that the wheel on PyPI has exactly the code in the git
   tag and nothing else. It builds the image there from the tag, pushes it as
   `:0.8.0-node` for amd64 and arm64, and uses that digest, not the one from CI.
   Then it writes `node.json` and signs it. The key has a passphrase, so a person
   has to be there.
4. Merge the two files. That is the moment nodes start to see it.

Building the image there is what makes a break-in at GitHub or Docker Hub not
enough. Comparing an image from CI would only cover our own code, not the Python
packages around it. What stays trusted is the maintainer's computer, the base
image and packages named by hash in the repository, and Debian's signed packages.

CI checks on every pull request that `node.json` has a good signature, a
higher `serial` than the one on `main`, and an `issued` time less than six hours
old, because the waiting time below counts from there.

## What the node does

`dnsmesh-node-update` is one Python file that uses only the standard library and
`ssh-keygen`. A systemd timer runs it as root every hour, at a random minute.
Only one runs at a time.

1. Download `node.json` and its signature. Check the signature against the
   trusted keys before reading anything else in it.
2. Stop here, without an error, unless all of this is true:
   - the version is newer than the one installed,
   - it did not fail on this node before,
   - the installed version is at least `min_version`,
   - `serial` is not lower than the highest one seen,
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

**Healthy** means three things, all the way through the two minutes: the process
did not restart, `/health` says ok, and the node answers DNS over UDP and over
TCP. For DNS, the script asks one question before the switch and again after it,
and wants the same response code. So it also works on a node without a zone of
its own. No answer or `SERVFAIL` is never healthy. If the node is already
unhealthy before the switch, the update does not start.

**Going back** switches to the old version with the database as it is now. If
the old version starts but does not get healthy with it, the copy from step 4 is
put back. That loses what was published in those minutes, so it is the second
choice. It happens at most once, and never to a node that works. The version is
then noted as failed on this node and not tried again. A newer one is.

If the old version does not work either, a person has to look. From then on the
updater only tries to start the node, and leaves its data alone.

Older code has to refuse a database it does not understand, or it could damage
it without anybody noticing. The token, TSIG and heartbeat databases have such a
version check. `dmp.db` does not, so 0.8.0 adds it.

**If the power goes out in the middle,** a file written before every step says
how far it got. The next run, also at boot, continues from there. A new version
that is running gets its two minutes again and stays if it is healthy. After two
cuts it goes back. If the databases were just being put back, that is finished
at boot before the node starts, so it never runs on half of its data.

## Settings

`/etc/dnsmesh/update.conf`, or `/opt/dnsmesh/update.conf` with Docker:

| Setting | Default | Meaning |
|---|---|---|
| `ENABLED` | `0` | Set to 1 by the setup script |
| `DELAY_HOURS` | `24` | How long to wait after `issued` |

One node is set to 0 hours and goes first. `dnsmesh.pro` is a good one, because
few people use it. The rest follow a day later. To stop a bad release in that
day, run `sign_node_release.py --withdraw`. It signs the previous release again
with a higher `serial`, and nodes that did not install the bad one yet then
refuse it.

## Seeing what happened

Nodes already publish the version they run in their signed heartbeat record. A
scheduled workflow reads it for `dnsmesh.io`, `dnsmesh.de` and `dnsmesh.pro`,
and opens an issue when the first node is still behind eight hours after `issued`,
when another is behind after 36 hours, or when one does not answer. Eight hours
leaves most of the day to withdraw the release. It uses the existing
`report-ci-failure` action. Other operators see nothing from this; heartbeats
are off unless they turned them on.

On the node, `journalctl -u dnsmesh-node-update` has the whole story, and
`dnsmesh-node-update --status` prints the last result.

## Turning it on

`deploy/auto-update/setup.sh`, run once as root. It finds out which kind of
install it is, puts the script, the trusted keys and the timer in place, and
turns `/opt/dnsmesh/venv` into a link. With Docker it also moves the image name
in `compose.yml` to `${DMP_IMAGE:-...}`. Then it runs a check that changes
nothing. Run with `--remove` it takes all of that away and leaves the node as it
is.

It changes only that one line of `compose.yml`, because operators edit that file.

The two existing `upgrade.sh` scripts would undo this: one replaces
`compose.yml`, the other installs into the folder kept for going back. On a node
with auto-update they run `dnsmesh-node-update --now` instead, which skips the
waiting time, and change nothing else.

## What can still go wrong

- A signed release with a mistake in it that still passes the health check
  reaches every node. The day between the first node and the rest is for that.
- Whoever controls GitHub can hide a release from nodes. They then stay on the
  old version, and the scheduled workflow is what notices, so it can be hidden
  from too. They cannot make a node install something that was never signed.
- A node that was off while a release was withdrawn has not seen the higher
  `serial`. Whoever controls GitHub could still give it the withdrawn one.
- A node is down for some seconds during the switch, and for about two to three
  minutes when a release does not start.

## Tests

- Signature: good, bad, wrong key, spare key, changed file, missing file.
- Every reason to stop in step 2, and an old `node.json` played back.
- The lock installs on Python 3.10 and up.
- A node without a zone, and a node that was unhealthy to begin with.
- A full native update and a full Docker update in CI: one that works, one that
  does not start, one that starts and then stops answering, and one that
  upgrades the database and then fails.
- Power loss at each step, by killing the script there.

## Order of work

1. The version check in `dmp.db` and the lock for nodes.
2. The updater, the setup script and the change to both `upgrade.sh`, with tests.
3. The signing script, the CI check and the scheduled workflow.
4. Release 0.8.0. Turn it on by hand on `dnsmesh.pro`, then on the other two.
5. Release 0.8.1 as the first one that arrives by itself.
