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

Reading the wall is always on. Every node serves the feed over HTTP and
over DNS.

Posting needs a served zone and DNS UPDATE enabled
(`DMP_DNS_UPDATE_ENABLED=1`). With no served zone every wall UPDATE is
refused, and `/v1/wall/policy` reports `allowed: false`. That route
reflects the zone only. It does not check whether UPDATE is enabled.

A post is signed by the author's identity key. The node accepts it only
from the author's own node zone, and only through a TSIG key whose scope
covers the author's wall name.

## The eight settings

Set these as environment variables and restart the node.

| Variable | Default | Meaning |
|---|---|---|
| `DMP_WALL_POSTING` | `everyone` | Who may post: `everyone`, `list` or `nobody`. |
| `DMP_WALL_POSTERS` | empty | Comma-separated usernames. Used only when posting is `list`. |
| `DMP_WALL_MAX_CHARS` | `280` | Longest post text, at least 1. |
| `DMP_WALL_DAILY_LIMIT` | `20` | Posts per user per 24 hours, counted by the time the node received them. `0` stops all new posts. |
| `DMP_WALL_MAX_AGE_SECONDS` | `2592000` (30 days) | How long a post is kept and shown. |
| `DMP_WALL_FEED_SIZE` | `50` | How many posts the feed keeps. |
| `DMP_WALL_DB_PATH` | next to the record database, with `_wall` added to the name (`dmp.db` becomes `dmp_wall.db`) | The wall's own sqlite file. |
| `DMP_WALL_BLOCKLIST_PATH` | unset | Path to a block list file. |

A bad value stops the node at start with a message that names the
variable.

## What "nobody" means

`DMP_WALL_POSTING=nobody` closes the wall to new local posts. Every
UPDATE that adds a post on this node is refused. Authors can still
delete their own posts. The node still serves the posts it
holds, still copies posts from other nodes, and still shows the page
and feed.

`list` with an empty `DMP_WALL_POSTERS` behaves the same way, and so
does a daily limit of `0`: new posts stop, deletes still work. The node
logs a warning at start.

## The block list

The file has one entry per line. Blank lines are ignored. Anything
after `#` is a comment.

```
# a single post, by its 32-character hex id
00112233445566778899aabbccddeeff

# every post by one author
author:mallory@mesh.example.com
```

The node reads the file at start and again on each wall worker tick
(every 300 seconds, fixed). A change takes effect within about five
minutes, with no restart. If the file exists but cannot be read, the
node keeps the list it had. If the file is missing, the list is cleared
and everything is unblocked at the next tick.

Blocked posts are hidden from the feed, the page and the DNS answers.
They are not deleted from anyone else's node. Block lists are per node.

## Where to read it

| Route | What it returns |
|---|---|
| `GET /v1/wall` | The feed as JSON. Cached for 30 seconds. |
| `GET /v1/wall/policy?user=<name>` | The node's rules, and for a user, whether they may post and how many posts they have left today. |
| `GET /wall` | A plain web page of the feed. |
| TXT `_dnsmesh-wall.<zone>` | The signed posts, as DNS records. |

The HTTP routes return 429 when a client sends too many requests. They
return 404 only if the HTTP API was built without a wall store, which
the node never does.

## Deleting a post

An author deletes their own post with a DNS UPDATE. Peers drop it only
under these conditions:

- The origin still serves other posts.
- The deleted post is dated at or after the oldest post the origin still
  serves.

Older posts stay on peers until they age out. So do posts that roll off
the origin's index. An empty or unreadable index applies no rule, so the
last post left on a peer stays too.

To remove a post from your own node at once, add it to the block list.
It leaves the feed within about five minutes.
