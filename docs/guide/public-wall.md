---
title: Public wall (operators)
layout: default
parent: User Guide
nav_order: 7
---

# Public wall: operator settings
{: .no_toc }

1. TOC
{:toc}

A node can host a public wall. It is a short feed of signed text posts
that anyone can read. People post by DNS UPDATE, using the same TSIG
key they got when they registered. Nodes copy each other's walls.

Posts are **public and not encrypted**. Do not put anything on a wall
that you would not put on a billboard.

## What a node needs

Every node serves the feed over HTTP. Over DNS, a node answers wall
names only for the zone it serves, and only when DNS UPDATE is enabled
or apex records are set (`DMP_DNS_APEX_A` and the other
`DMP_DNS_APEX_*` settings).

Posting needs a served zone and DNS UPDATE enabled
(`DMP_DNS_UPDATE_ENABLED=1`). With no served zone every wall UPDATE is
refused. In that case `/v1/wall/policy?user=<name>` reports
`allowed: false` and `remaining: 0` for a name that fits the wall's
name rule (below). Without a `user`, or with a name outside that rule,
the route reports `allowed: null` and `remaining: null`, zone or not.
The route reflects the zone only. It does not check whether UPDATE is
enabled.

A post is signed by the author's identity key. The node accepts it only
from the author's own node zone, and only through a TSIG key whose scope
covers the author's wall name. The username must match the wall's own
name rule, which is stricter than registration: 1 to 64 lowercase
letters, digits, `.`, `_` and `-`, starting with a letter or digit. A
registered name outside it (for example one with `+`) cannot post. Peers apply the same
rule to every post they copy.

### Other nodes find your wall by your served zone

Other nodes learn your zone from your heartbeat and read
`_dnsmesh-wall.<zone>` under it. The heartbeat advertises the served
zone (`DMP_SERVED_ZONE`, or the first of `DMP_CLAIM_PROVIDER_ZONE`,
`DMP_CLUSTER_BASE_DOMAIN`, `DMP_DOMAIN` and `DMP_NODE_HOSTNAME` that is
set), and the wall is served under that same zone, so the two always
match. If another operator adds your node to their seeds by hand, they
must use that zone too.

### One node per zone

The wall store is per node and is not copied between nodes of a
cluster. A zone answered by several nodes is not supported for the
wall: each node holds only the posts made to it, so peers reading the
zone would see posts come and go depending on which node answered.
Serve each wall zone from one node.

## The eight settings

Set these as environment variables and restart the node.

| Variable | Default | Meaning |
|---|---|---|
| `DMP_WALL_POSTING` | `everyone` | Who may post: `everyone`, `list` or `nobody`. |
| `DMP_WALL_POSTERS` | empty | Comma-separated usernames. Used only when posting is `list`. |
| `DMP_WALL_MAX_CHARS` | `280` | Longest post text, from 1 to 1000. Peers drop posts longer than 1000 characters, so a higher value is refused. |
| `DMP_WALL_DAILY_LIMIT` | `20` | Posts per user per 24 hours, counted by the time the node received them. `0` stops all new posts. |
| `DMP_WALL_MAX_AGE_SECONDS` | `2592000` (30 days) | How long a post is kept and shown. |
| `DMP_WALL_FEED_SIZE` | `50` | How many posts the feed shows, and how many posts the node keeps from each peer zone. |
| `DMP_WALL_DB_PATH` | next to the record database, with `_wall` added to the name (`dmp.db` becomes `dmp_wall.db`) | The wall's own sqlite file. |
| `DMP_WALL_BLOCKLIST_PATH` | unset | Path to a block list file. |

A bad value (not a number, below the minimum, above 1000 for
`DMP_WALL_MAX_CHARS`, or an unknown posting mode) stops the node at
start with a message that names the variable. Two settings that close
the wall are not refused: `DMP_WALL_POSTING=list` with an empty
`DMP_WALL_POSTERS` starts the node and logs a warning, and
`DMP_WALL_DAILY_LIMIT=0` starts it without one.

### How long posts are kept

Posts made on this node leave by age (`DMP_WALL_MAX_AGE_SECONDS`) or
by the author's delete. No number of posts from peers can push them
out. A block hides them but does not delete them.

Posts copied from peers can leave in four ways, each on its own:

- **Age.** A copied post older than the maximum age is removed, and is
  never stored in the first place.
- **Caps.** Copied posts are kept up to `DMP_WALL_FEED_SIZE` per peer
  zone, and up to 25 times `DMP_WALL_FEED_SIZE` in all, newest first.
  A newer copied post can push an older one out at any time, whatever
  the absence rule (below) would keep.
- **The block list.** A copied post the list covers is deleted.
- **The absence rule.** A copied post the origin stops serving may be
  dropped; see "Deleting a post" below.

The feed shows the newest `DMP_WALL_FEED_SIZE` posts of both kinds.

## Upgrading

After an upgrade to a version with the wall, posting is on for every
registered user whose name fits the wall's name rule, because
`DMP_WALL_POSTING` defaults to `everyone`. Registered names outside that
rule (for example one with `+`) cannot post, whatever the setting. To
keep the wall closed, set this before you restart:

```
DMP_WALL_POSTING=nobody
```

To let only some users post, use a list:

```
DMP_WALL_POSTING=list
DMP_WALL_POSTERS=alice,bob
```

## What "nobody" means

`DMP_WALL_POSTING=nobody` closes the wall to new local posts. Every
UPDATE that adds a post on this node is refused. Authors can still
delete their own posts. The node still serves the posts it
holds, still copies posts from other nodes, and still shows the page
and feed.

`list` with an empty `DMP_WALL_POSTERS` behaves the same way, and so
does a daily limit of `0`: new posts stop, deletes still work. For the
empty list the node logs a warning at start; for a daily limit of `0`
it logs nothing.

## The block list

The file has one entry per line. Blank lines are ignored. Anything
after `#` is a comment.

```
# one post, by its author and 32-character hex id (recommended)
post:mallory@peer.example.net:00112233445566778899aabbccddeeff

# every post with this id, whoever wrote it
00112233445566778899aabbccddeeff

# every post by one author
author:mallory@mesh.example.com

# every post from one zone, and the zone is not read at all
zone:spam.example.net
```

A post id is chosen by its author, so two authors can use the same id.
A bare id blocks every post with that id, including a post made on this
node that a peer copied the id of. For posts copied from peers, use the
`post:<username>@<zone>:<id>` form, which blocks only that author's
post.

The node reads the file at start, on each wall worker tick, before it
stores posts copied from a peer, and whenever it serves the feed, the
page or a DNS answer and the file's modification time or size has
changed (checked at most once a second). A change applies to answers
the node generates within seconds, with no restart. Answers already
handed out can be cached for longer: the HTTP feed for up to 30
seconds, and DNS answers for their TTL (300 seconds) by any resolver
that holds them.

Only a removed file clears the list, unblocking everything. If the
file cannot be read for any other reason (permissions, a bad byte, a
directory in its place), the node keeps the list it had and tries
again at the next check.

A `zone:` entry covers posts whose author is in that zone, and posts
copied from that zone. This node stops reading the zone's wall.

When the node next reads the list, blocked posts leave the feed, the
page and the DNS answers it generates. Blocked posts made on this node stay stored
and come back when the entry is removed. Blocked posts copied from peers
are deleted, and posts from peers that the list covers are never
stored; if you remove the entry, they are copied in again on a later
tick.

Block lists are per node, and a block does not delete a post from
anyone else's node. There is one way a block reaches other nodes:
blocking a post made on this node removes it from this node's DNS
index. Peers that copy this node then drop it, under the same
conditions as an author's delete (see below): only if this node still
serves other posts and the blocked post is dated after the oldest one
it still serves.

## Where to read it

| Route | What it returns |
|---|---|
| `GET /v1/wall` | The feed as JSON. Cached for 30 seconds. |
| `GET /v1/wall/policy?user=<name>` | The node's rules, and for a user, whether they may post and how many posts they have left today. |
| `GET /wall` | A plain web page of the feed. |
| TXT `_dnsmesh-wall.<zone>` | The signed posts, as DNS records. |

The HTTP routes return 429 when a client sends too many requests. They
return 404 when the HTTP API has no wall store or no wall policy. A node
started as usual always has both, so it does not return 404 for these
routes.

## Deleting a post

An author deletes their own post with a DNS UPDATE. It leaves this
node at once. An UPDATE that both deletes and adds the same post id is
refused, and so is one that adds a post under an id already used by a
different stored post of that author.

Peers learn of a delete only through the absence rule: a peer drops a
copied post that the origin no longer serves, only when both hold:

- The origin still serves other posts.
- The deleted post is dated after the oldest post the origin still
  serves.

The absence rule itself never drops older posts, posts that roll off
the origin's index, or posts dated in the same second as the oldest
post the origin still serves. An empty or unreadable index applies no
rule, so the last post left on a peer is not dropped by it either. Such
posts can still leave a peer by its caps, its block list or age (see
"How long posts are kept").

If an author deletes a post and later posts again under the same id,
a peer replaces its copy with the new post on a later fetch that
includes it and verifies the author's current key. A fetch that does
not reach the author's identity lookup (the per-zone lookup limit), or
whose lookup fails or is ambiguous, leaves the old copy in place until
a later one succeeds.

To remove a post from your own node, add it to the block list. It
leaves the answers this node generates within seconds; cached copies
can last up to 30 seconds over HTTP and 300 seconds over DNS.
