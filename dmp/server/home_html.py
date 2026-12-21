"""HTML for the node's home page: what DNS Mesh is, this node, its peers,
and the public timeline.

Post text, authors, origins and peer endpoints come from other nodes, so
every interpolated value goes through ``html.escape(..., quote=True)``.
The only markup left unescaped is what this module writes itself, and
newlines in posts become ``<br>`` strictly after escaping. Pure function,
no I/O: the handler gathers the facts and this module draws them.
"""

from __future__ import annotations

import hashlib
import html as _html
import time
from dataclasses import dataclass, field
from typing import List, Optional, Sequence
from urllib.parse import urlsplit

from dmp.server.heartbeat_html import DirectoryRow, _row_html, is_web_url
from dmp.server.wall_policy import WallPolicy
from dmp.server.wall_store import WallRow

APP_URL = "https://github.com/oscarvalenzuelab/dnsmesh-app/releases/latest"
DOCS_URL = "https://ovalenzuela.com/DNSMeshProtocol/"
SOURCE_URL = "https://github.com/oscarvalenzuelab/DNSMeshProtocol"
HEARTBEAT_GUIDE_URL = "https://ovalenzuela.com/DNSMeshProtocol/deployment/heartbeat"

# Registration modes the Join box knows how to describe.
JOIN_TSIG = "tsig"
JOIN_NO_UPDATE = "self-service-no-update"
JOIN_MULTI = "multi-tenant"
JOIN_LEGACY = "legacy"
JOIN_OPEN = "open"

_AVATAR_COLOURS = (
    "#1d72b8",
    "#8250df",
    "#bf3989",
    "#1a7f37",
    "#bc4c00",
    "#0a7d8c",
    "#cf222e",
    "#6e7781",
)


@dataclass(frozen=True)
class WallView:
    policy: WallPolicy
    zone: str
    # None when the feed could not be read; [] when there are no posts.
    rows: Optional[List[WallRow]]


@dataclass(frozen=True)
class HomePage:
    identity: str
    host: str
    zone: str
    version: str
    now: int
    record_count: Optional[int] = None
    operator_spk_hex: str = ""
    self_endpoint: str = ""
    # None when discovery is off on this node.
    peers: Optional[List[DirectoryRow]] = None
    wall: Optional[WallView] = None
    join_mode: str = JOIN_OPEN
    join_allowlist: Sequence[str] = field(default_factory=tuple)
    join_key_days: int = 90


def _esc(value: object) -> str:
    return _html.escape(str(value), quote=True)


def _short_age(ts: int, now: int) -> str:
    secs = max(0, int(now) - int(ts))
    if secs < 60:
        return "now"
    if secs < 3600:
        return f"{secs // 60}m"
    if secs < 86400:
        return f"{secs // 3600}h"
    return f"{secs // 86400}d"


def _ago(ts: int, now: int) -> str:
    short = _short_age(ts, now)
    return "just now" if short == "now" else f"{short} ago"


def _utc(ts: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(ts)))


def _avatar_colour(author: str) -> str:
    digest = hashlib.sha256(author.lower().encode("utf-8")).digest()
    return _AVATAR_COLOURS[digest[0] % len(_AVATAR_COLOURS)]


def _post_html(row: WallRow, *, zone: str, now: int) -> str:
    name, at, domain = row.author.rpartition("@")
    if not at:
        name, domain = row.author, ""
    letter = (name[:1] or "?").upper()
    handle = f' <span class="h">@{_esc(domain)}</span>' if domain else ""
    text = _esc(row.text).replace("\r\n", "\n").replace("\n", "<br>")
    via = ""
    if row.origin and row.origin.lower().rstrip(".") != zone.lower().rstrip("."):
        via = f'<div class="via">via {_esc(row.origin)}</div>'
    return (
        '<article class="post">'
        f'<div class="av" style="background:{_avatar_colour(row.author)}" '
        f'aria-hidden="true">{_esc(letter)}</div>'
        "<div>"
        f'<div class="who"><strong>{_esc(name)}</strong>{handle} · '
        f'<span class="t" title="{_esc(_utc(row.ts))}">'
        f"{_esc(_short_age(row.ts, now))}</span></div>"
        f'<div class="text">{text}</div>{via}'
        "</div></article>"
    )


def _can_post_at_all(wall: WallView) -> bool:
    # Without a served zone the node refuses every wall write.
    return bool(wall.zone) and wall.policy.posting != "nobody"


def _who_can_post(wall: WallView) -> str:
    policy = wall.policy
    if not wall.zone:
        return "Nobody (this node has no wall zone set)"
    if policy.posting == "everyone":
        return "Anyone registered here"
    if policy.posting == "list":
        return "People the operator chose"
    return "Nobody (posts from other nodes still show)"


def _kept_for(seconds: int) -> str:
    """The retention period, exactly: the largest unit that divides it."""
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            n = seconds // size
            return f"{n} {unit}" if n == 1 else f"{n} {unit}s"
    return f"{seconds} second" if seconds == 1 else f"{seconds} seconds"


def _facts_html(page: HomePage) -> str:
    facts = []
    if page.zone:
        facts.append(("Zone", f"<code>{_esc(page.zone)}</code>"))
    if page.wall is not None:
        p = page.wall.policy
        facts.append(("Who can post", _esc(_who_can_post(page.wall))))
        facts.append(("Post length", f"Up to {p.max_chars} characters"))
        facts.append(("Daily limit", f"{p.daily_limit} posts per person"))
        facts.append(("Posts kept", _esc(_kept_for(p.max_age_seconds))))
    if page.record_count is not None:
        facts.append(("Records served", _esc(page.record_count)))
    facts.append(("Version", _esc(page.version)))
    rows = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts)
    return f'<dl class="facts">{rows}</dl>'


def _peer_label(endpoint: str) -> str:
    try:
        return urlsplit(endpoint).hostname or endpoint
    except ValueError:
        return endpoint


def _peers_html(page: HomePage) -> str:
    if page.peers is None:
        body = '<span class="muted">Discovery is off on this node.</span>'
    else:
        others = [r for r in page.peers if r.endpoint != page.self_endpoint]
        if not others:
            body = '<span class="muted">No other nodes heard from yet.</span>'
        else:
            pills = []
            for r in others:
                age = max(0, page.now - r.ts)
                dot = "dot" if age < 3600 else "dot stale"
                label = _esc(_peer_label(r.endpoint))
                inner = (
                    f'<span class="{dot}"></span>{label}'
                    f"<i>{_esc(_ago(r.ts, page.now))}</i>"
                )
                if is_web_url(r.endpoint):
                    pills.append(
                        f'<a class="peer" href="{_esc(r.endpoint)}">{inner}</a>'
                    )
                else:
                    pills.append(f'<span class="peer">{inner}</span>')
            body = "".join(pills)
    return (
        f'<section class="peers" aria-label="Peers"><b>Talking to</b>{body}</section>'
    )


def _timeline_html(page: HomePage) -> str:
    wall = page.wall
    if wall is None:
        return (
            '<main class="timeline" id="timeline">'
            '<div class="tl-head"><h1>Public timeline</h1></div>'
            '<p class="empty">This node does not host a public wall.</p>'
            "</main>"
        )
    if wall.rows is None:
        listing = (
            '<p class="empty">The posts could not be loaded just now. '
            "Try again in a minute.</p>"
        )
    elif not wall.rows:
        invite = (
            " Be the first: post from the DNS Mesh app."
            if _can_post_at_all(wall)
            else ""
        )
        listing = f'<p class="empty">No posts yet.{invite}</p>'
    else:
        listing = "".join(
            _post_html(r, zone=wall.zone, now=page.now) for r in wall.rows
        ) + (
            f'<div class="more">Showing up to {wall.policy.feed_size} '
            "of the newest posts</div>"
        )
    return (
        '<main class="timeline" id="timeline">'
        '<div class="tl-head"><h1>Public timeline</h1>'
        "<small>newest first · this node and its peers</small></div>"
        f"{listing}</main>"
    )


def _post_box_html(page: HomePage) -> str:
    wall = page.wall
    if wall is None:
        return ""
    if not _can_post_at_all(wall):
        say = "Posting is turned off on this node. You still see posts from its peers."
    elif wall.policy.posting == "list":
        say = "Only people the operator chose can post here. Posts are written from the DNS Mesh app."
    else:
        say = "Posts are signed by your own key, so they are written from the DNS Mesh app, not this page."
    return (
        '<div class="box cta"><h2>Want to post?</h2>'
        f"<p>{_esc(say)}</p>"
        f'<a class="btn" href="{APP_URL}">Get the app</a>'
        '<p class="small">Then pick <em>Public wall</em> in the menu.</p></div>'
    )


def _join_html(page: HomePage) -> str:
    host = _esc(page.host)
    mode = page.join_mode
    if mode == JOIN_TSIG:
        if page.join_allowlist:
            allow = "Only these address domains can register: " + ", ".join(
                f"<code>{_esc(d)}</code>" for d in page.join_allowlist
            )
        else:
            allow = "Any <code>name@domain</code> address can register."
        body = (
            "<details open><summary>With the app (easiest)</summary>"
            f"<p>Create an identity, pick <code>{host}</code> as your node, "
            "and register. That's it.</p></details>"
            "<details><summary>With the command line</summary>"
            "<pre>pipx install dnsmesh\n"
            "read -rs DMP_PASSPHRASE; export DMP_PASSPHRASE\n"
            f"dnsmesh init alice@&lt;your-zone&gt; --endpoint {host}\n"
            f"dnsmesh tsig register --node {host}\n"
            "dnsmesh identity publish</pre>"
            "<p>Your passphrase is the only thing protecting your identity. "
            "Lose it and the identity is gone; there is no recovery.</p>"
            f"<p>{allow} Keys last {page.join_key_days} days.</p></details>"
        )
    elif mode == JOIN_NO_UPDATE:
        body = (
            "<p>Sign-up is on, but this node does not take DNS UPDATE writes "
            "yet (<code>DMP_DNS_UPDATE_ENABLED=1</code>). Once it does, "
            f"<code>dnsmesh tsig register --node {host}</code> will work.</p>"
        )
    elif mode == JOIN_MULTI:
        body = (
            "<p>Sign-up is closed here. The operator hands out keys on "
            f"request: ask the operator of <code>{_esc(page.identity)}</code>.</p>"
        )
    elif mode == JOIN_LEGACY:
        body = (
            "<p>This node uses one operator token for its own HTTP writes. "
            "Protocol writes go through DNS UPDATE with per-user keys, which "
            "this node does not hand out yet. Ask the operator for access.</p>"
        )
    else:
        body = (
            "<p>This node is in <strong>open</strong> mode and accepts writes "
            "without a key. Operators should set "
            "<code>DMP_AUTH_MODE=multi-tenant</code>, "
            "<code>DMP_DNS_UPDATE_ENABLED=1</code> and "
            "<code>DMP_REGISTRATION_ENABLED=1</code> before going public.</p>"
        )
    return f'<div class="box" id="join"><h2>Join this node</h2>{body}</div>'


def _developers_html(page: HomePage) -> str:
    host = _esc(page.host)
    zone = _esc(page.zone) if page.zone else "&lt;zone&gt;"
    apis = []
    if page.wall is not None:
        apis += [
            '<a href="/v1/wall">/v1/wall</a>',
            '<a href="/v1/wall/policy">/v1/wall/policy</a>',
        ]
    apis += ['<a href="/health">/health</a>', '<a href="/stats">/stats</a>']
    parts = [
        "<details><summary>Check this node over DNS</summary>"
        f"<pre>dig @{host} _dnsmesh-heartbeat.{zone} TXT +short\n"
        f"dig @{host} _dnsmesh-seen.{zone} TXT +short</pre>"
        "<p>Each answer is a signed heartbeat. Check them with "
        f"<code>dnsmesh peers {_esc(page.zone or page.host)}</code>.</p></details>",
        "<details><summary>APIs</summary><p>" + " · ".join(apis) + "</p></details>",
    ]
    if page.peers is None:
        parts.append(
            "<details><summary>Turn on discovery</summary>"
            "<p>Set these and restart the node so it can find peers:</p>"
            "<pre>DMP_HEARTBEAT_ENABLED=1\n"
            "DMP_HEARTBEAT_SELF_ENDPOINT=https://your-public-host\n"
            "DMP_HEARTBEAT_OPERATOR_KEY_PATH=/path/to/operator-ed25519.hex</pre>"
            f'<p>See the <a href="{HEARTBEAT_GUIDE_URL}">heartbeat guide</a>.</p>'
            "</details>"
        )
    else:
        table_rows = "".join(_row_html(r, now=page.now) for r in page.peers)
        parts.append(
            "<details><summary>Peers table</summary>"
            "<table><thead><tr><th>Endpoint</th><th>Operator key</th>"
            "<th>Version</th><th>Last heard</th><th>Sources</th></tr></thead>"
            f"<tbody>{table_rows}</tbody></table></details>"
        )
    if page.operator_spk_hex:
        parts.append(
            "<details><summary>Operator key</summary>"
            f"<p><code>{_esc(page.operator_spk_hex)}</code></p></details>"
        )
    return (
        '<div class="box" id="developers"><h2>For developers</h2>'
        + "".join(parts)
        + "</div>"
    )


_STYLE = """
:root{--bg:#f5f7f9;--card:#fff;--line:#e1e6eb;--ink:#14171a;--muted:#5b6670;--accent:#1d72b8;--ok:#1a7f37}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,pre{font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace}
code{overflow-wrap:anywhere}
.top{background:var(--card);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:2}
.top .in{max-width:1080px;margin:0 auto;padding:.6em 1em;display:flex;align-items:center;gap:1.2em;flex-wrap:wrap}
.brand{font-weight:700;font-size:18px;color:var(--ink)}.brand span{color:var(--accent)}
.badge{font-size:12px;padding:.1em .6em;border-radius:99px;background:#e6ffec;color:var(--ok)}
nav{margin-left:auto;display:flex;gap:1em;font-size:14px;flex-wrap:wrap}nav a{color:var(--muted)}
.hero{max-width:1080px;margin:1.2em auto 0;padding:0 1em;display:grid;grid-template-columns:1.4fr 1fr;gap:1em}
.box{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1em 1.2em}
.box h2{font-size:13px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:0 0 .5em}
.hero p{margin:.2em 0 .6em}
.facts{display:grid;grid-template-columns:auto 1fr;gap:.2em .8em;font-size:14px;margin:0}
.facts dt{color:var(--muted)}.facts dd{margin:0}
.peers{max-width:1080px;margin:1em auto 0;padding:0 1em;display:flex;gap:.6em;align-items:center;flex-wrap:wrap;font-size:14px}
.peers b{color:var(--muted);font-weight:600;margin-right:.3em}
.peer{background:var(--card);border:1px solid var(--line);border-radius:99px;padding:.25em .8em;color:var(--ink)}
.peer i{font-style:normal;color:var(--muted);font-size:12px;margin-left:.4em}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#2da44e;margin-right:.4em}
.dot.stale{background:#d29922}
.muted{color:var(--muted)}
.main{max-width:1080px;margin:1em auto 3em;padding:0 1em;display:grid;grid-template-columns:1fr 320px;gap:1em;align-items:start}
.timeline{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
.tl-head{padding:.8em 1.2em;border-bottom:1px solid var(--line);display:flex;align-items:baseline;gap:.8em;flex-wrap:wrap}
.tl-head h1{font-size:20px;margin:0}.tl-head small{color:var(--muted)}
.post{display:flex;gap:.8em;padding:.9em 1.2em;border-bottom:1px solid var(--line)}
.av{flex:none;width:42px;height:42px;border-radius:50%;display:grid;place-items:center;color:#fff;font-weight:700}
.who{font-size:14px;overflow-wrap:anywhere}.who .h,.who .t{color:var(--muted)}
.text{margin-top:.15em;overflow-wrap:anywhere}
.via{font-size:12px;color:var(--muted);margin-top:.3em}
.more,.empty{text-align:center;padding:1em;font-size:14px;color:var(--muted);margin:0}
.side{display:flex;flex-direction:column;gap:1em;position:sticky;top:4.2em}
.cta{background:#eef6fd;border-color:#c9e1f5}.cta p{margin:.2em 0 .6em;font-size:14px}
.btn{display:inline-block;background:var(--accent);color:#fff;padding:.45em 1em;border-radius:99px;font-weight:600;font-size:14px}
details{border-top:1px solid var(--line);padding:.5em 0}details:first-of-type{border-top:0}
summary{cursor:pointer;font-weight:600;font-size:14px}
details pre{background:#f6f8fa;border:1px solid var(--line);border-radius:6px;padding:.6em;overflow-x:auto;white-space:pre-wrap}
details p,.box>p{font-size:13.5px;color:var(--muted);margin:.4em 0}
.small{font-size:13px;color:var(--muted)}
table{border-collapse:collapse;width:100%;font-size:12px;margin-top:.4em}
th,td{border:1px solid var(--line);padding:.3em .4em;text-align:left;overflow-wrap:anywhere}
td.fresh{color:var(--ok)}td.stale{color:#9a6700}
@media (max-width:820px){.hero,.main{grid-template-columns:1fr}.side{position:static}nav{margin-left:0;width:100%}}
"""


def render_home(page: HomePage) -> str:
    """Render the node's home page as one complete HTML document."""
    nav = []
    if page.wall is not None:
        nav.append('<a href="#timeline">Timeline</a>')
    nav += [
        '<a href="#join">Join this node</a>',
        '<a href="#developers">For developers</a>',
        '<a href="#about">About</a>',
    ]
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f"<title>{_esc(page.host)} — DNS Mesh node</title>"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<style>{_STYLE}</style></head><body>"
        '<header class="top"><div class="in">'
        '<a class="brand" href="/">DNS<span>Mesh</span></a>'
        f"<span>{_esc(page.host)}</span>"
        f'<span class="badge">● online · {_esc(page.version)}</span>'
        f'<nav>{"".join(nav)}</nav></div></header>'
        '<section class="hero">'
        '<div class="box" id="about"><h2>About DNS Mesh</h2>'
        "<p><strong>Private messages, carried over DNS.</strong> Your name is "
        "your address, like <code>alice@example.com</code>. No phone number "
        "and no central server: nodes like this one pass signed, end-to-end "
        "encrypted messages to each other through DNS.</p>"
        '<p class="small">The public timeline is the one thing that is '
        "<em>not</em> private: short signed posts anyone can read. "
        f'<a href="{SOURCE_URL}">Source</a> · <a href="{DOCS_URL}">Docs</a></p>'
        "</div>"
        f'<div class="box"><h2>About this node</h2>{_facts_html(page)}</div>'
        "</section>"
        f"{_peers_html(page)}"
        '<div class="main">'
        f"{_timeline_html(page)}"
        '<aside class="side">'
        f"{_post_box_html(page)}{_join_html(page)}{_developers_html(page)}"
        "</aside></div></body></html>\n"
    )
