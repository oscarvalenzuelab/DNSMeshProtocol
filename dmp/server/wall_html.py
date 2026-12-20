"""HTML rendering for the public wall page.

Post text is untrusted input from any node in the mesh, so every
interpolated value goes through ``html.escape(..., quote=True)``; the
only markup that is not escaped is what this module writes itself.
Newlines become ``<br>`` strictly after escaping.
"""

from __future__ import annotations

import html as _html
import time
from typing import List

from dmp.server.wall_store import WallRow


def _esc(value: object) -> str:
    return _html.escape(str(value), quote=True)


def _age(ts: int, now: int) -> str:
    secs = max(0, int(now) - int(ts))
    if secs < 60:
        return "just now"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


def render_wall_page(rows: List[WallRow], *, zone: str, now: int) -> str:
    items = []
    for r in rows:
        when = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(r.ts)))
        body = _esc(r.text).replace("\r\n", "\n").replace("\n", "<br>")
        items.append(
            '<li class="post">'
            f'<div class="meta"><strong>{_esc(r.author)}</strong> '
            f'<span title="{_esc(when)}">{_esc(_age(r.ts, now))}</span> '
            f"<small>via {_esc(r.origin)}</small></div>"
            f'<div class="text">{body}</div></li>'
        )
    listing = "<ul>" + "".join(items) + "</ul>" if items else "<p>No posts yet.</p>"
    title = f"Public wall — {_esc(zone)}" if zone else "Public wall"
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f"<title>{title}</title>"
        "<style>"
        "body{font:15px/1.5 system-ui,sans-serif;max-width:720px;"
        "margin:2em auto;padding:0 1em}"
        "ul{list-style:none;padding:0}"
        ".post{border-bottom:1px solid #ddd;padding:.75em 0}"
        ".meta{color:#555;font-size:13px}"
        ".text{margin-top:.25em;overflow-wrap:anywhere}"
        "</style></head><body>"
        f"<h1>{title}</h1>"
        f"{listing}"
        '<p><a href="/">Back to the node</a></p>'
        "</body></html>\n"
    )
