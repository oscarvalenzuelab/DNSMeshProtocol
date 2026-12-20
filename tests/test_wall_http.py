"""HTTP wall feed, policy and page."""

import time

import pytest
import requests

from dmp.network.memory import InMemoryDNSStore
from dmp.core.wall import WallPost
from dmp.server.http_api import DMPHttpApi
from dmp.server.wall_policy import WallPolicy
from dmp.server.wall_store import WallStore
from tests.test_http_api import _base, _free_port

ZONE = "mesh.example.com"


def _post(i: int, user: str, text: str, ts: int) -> WallPost:
    return WallPost(
        post_id=bytes([i]) * 16,
        ts=ts,
        username=user,
        zone=ZONE,
        ed25519_spk=bytes([i]) * 32,
        text=text,
    )


@pytest.fixture
def wall_api(tmp_path):
    store = InMemoryDNSStore()
    wall = WallStore(str(tmp_path / "wall.db"), max_age_seconds=86400, feed_size=100)
    api = DMPHttpApi(
        store,
        host="127.0.0.1",
        port=_free_port(),
        wall_store=wall,
        wall_policy=WallPolicy(),
        wall_zone=ZONE,
    )
    api.start()
    try:
        yield api, wall
    finally:
        api.stop()
        wall.close()


def _add(wall, i, user, text, ts):
    wall.add_local(_post(i, user, text, ts), f"wire{i}", int(time.time()))


def test_wall_json_lists_posts_newest_first(wall_api):
    api, wall = wall_api
    now = int(time.time())
    _add(wall, 1, "alice", "old", now - 100)
    _add(wall, 2, "bob", "new", now - 10)
    r = requests.get(_base(api) + "/v1/wall", timeout=5)
    assert r.status_code == 200
    assert r.headers["Cache-Control"] == "public, max-age=30"
    body = r.json()
    assert body["zone"] == ZONE
    assert [p["text"] for p in body["posts"]] == ["new", "old"]
    assert body["posts"][0]["author"] == f"bob@{ZONE}"
    assert set(body["posts"][0]) == {"id", "author", "origin", "ts", "text", "wire"}


def test_wall_policy_for_user(wall_api):
    api, wall = wall_api
    _add(wall, 1, "alice", "hi", int(time.time()))
    r = requests.get(_base(api) + "/v1/wall/policy?user=Alice", timeout=5)
    assert r.status_code == 200
    d = r.json()
    assert d["allowed"] is True
    assert d["remaining"] == d["daily_limit"] - 1


def test_wall_policy_without_user(wall_api):
    api, _ = wall_api
    for q in ("", "?user=", "?user=bad%20name!"):
        d = requests.get(_base(api) + "/v1/wall/policy" + q, timeout=5).json()
        assert d["allowed"] is None
        assert d["remaining"] is None


def test_wall_page_escapes_text(wall_api):
    api, wall = wall_api
    _add(wall, 1, "alice", '<script>alert(1)</script> & "q"', int(time.time()))
    r = requests.get(_base(api) + "/wall", timeout=5)
    assert r.status_code == 200
    assert r.headers["Content-Type"] == "text/html; charset=utf-8"
    assert (
        r.headers["Content-Security-Policy"]
        == "default-src 'none'; style-src 'unsafe-inline'"
    )
    assert "&lt;script&gt;" in r.text
    assert "<script>alert" not in r.text
    assert "&amp;" in r.text and "&quot;q&quot;" in r.text


def test_wall_page_escapes_author_and_origin():
    from dmp.server.wall_html import render_wall_page
    from dmp.server.wall_store import WallRow

    row = WallRow("ab", "<b>x</b>@z", "<i>o</i>", 1, "t", "w", False)
    page = render_wall_page([row], zone="<z>", now=10)
    assert "<b>x" not in page and "<i>o" not in page and "<z>" not in page
    assert "&lt;b&gt;x" in page


def test_wall_page_keeps_line_breaks(wall_api):
    api, wall = wall_api
    _add(wall, 1, "alice", "a\nb", int(time.time()))
    r = requests.get(_base(api) + "/wall", timeout=5)
    assert "a<br>b" in r.text


def test_wall_routes_404_without_store():
    api = DMPHttpApi(InMemoryDNSStore(), host="127.0.0.1", port=_free_port())
    api.start()
    try:
        for p in ("/v1/wall", "/v1/wall/policy", "/wall"):
            r = requests.get(_base(api) + p, timeout=5)
            assert r.status_code == 404
            assert r.json() == {"error": "not found"}
    finally:
        api.stop()


def test_root_links_to_wall(wall_api):
    api, _ = wall_api
    r = requests.get(_base(api) + "/", timeout=5)
    assert 'href="/wall"' in r.text and "Public wall" in r.text


def test_root_page_without_wall_has_no_stray_blank_line():
    api = DMPHttpApi(InMemoryDNSStore(), host="127.0.0.1", port=_free_port())
    api.start()
    try:
        r = requests.get(_base(api) + "/", timeout=5)
    finally:
        api.stop()
    assert "wall" not in r.text.lower()
    assert "/stats</a></li>\n</ul>" in r.text


def test_root_hides_wall_link_without_policy(tmp_path):
    wall = WallStore(str(tmp_path / "w.db"), max_age_seconds=86400, feed_size=100)
    api = DMPHttpApi(
        InMemoryDNSStore(),
        host="127.0.0.1",
        port=_free_port(),
        wall_store=wall,
        wall_zone=ZONE,
    )
    api.start()
    try:
        r = requests.get(_base(api) + "/", timeout=5)
        assert 'href="/wall"' not in r.text
        assert requests.get(_base(api) + "/wall", timeout=5).status_code == 404
    finally:
        api.stop()
        wall.close()


def test_policy_refuses_everyone_without_a_zone(tmp_path):
    wall = WallStore(str(tmp_path / "w.db"), max_age_seconds=86400, feed_size=100)
    api = DMPHttpApi(
        InMemoryDNSStore(),
        host="127.0.0.1",
        port=_free_port(),
        wall_store=wall,
        wall_policy=WallPolicy(),
        wall_zone="",
    )
    api.start()
    try:
        d = requests.get(_base(api) + "/v1/wall/policy?user=alice", timeout=5).json()
        assert d["allowed"] is False
        assert d["remaining"] == 0
        page = requests.get(_base(api) + "/wall", timeout=5).text
        assert "Public wall \u2014 <" not in page
        assert (
            "Public wall \u2014</" not in page and "Public wall \u2014 </" not in page
        )
    finally:
        api.stop()
        wall.close()


def test_wall_routes_return_500_when_the_store_fails(wall_api, monkeypatch, caplog):
    api, wall = wall_api

    def boom(*a, **k):
        raise RuntimeError("disk gone")

    monkeypatch.setattr(wall, "list_feed", boom)
    monkeypatch.setattr(wall, "count_local_since", boom)
    for p in ("/v1/wall", "/wall", "/v1/wall/policy?user=alice"):
        r = requests.get(_base(api) + p, timeout=5)
        assert r.status_code == 500, p
        assert r.json() == {"error": "internal error"}
        assert "disk gone" not in r.text
    logged = [
        rec
        for rec in caplog.records
        if rec.name == "dmp.server.http_api"
        and rec.exc_info
        and "wall 500" in rec.getMessage()
    ]
    assert len(logged) == 3
    assert all("disk gone" in str(rec.exc_info[1]) for rec in logged)


def test_wall_page_renderer_escapes_every_field():
    from dmp.server.wall_html import render_wall_page
    from dmp.server.wall_store import WallRow

    nasty = "<script>x</script>\"'&"
    row = WallRow("ab", f"{nasty}@z", nasty, 1, nasty, "w", False)
    page = render_wall_page([row], zone=nasty, now=10)
    esc = "&lt;script&gt;x&lt;/script&gt;&quot;&#x27;&amp;"
    assert "<script>" not in page
    assert page.count(esc) >= 4  # author, origin, text, zone (title + h1 add more)
    assert f"<strong>{esc}@z</strong>" in page
    assert f"<small>via {esc}</small>" in page
    assert f'<div class="text">{esc}</div>' in page
    assert f"<h1>Public wall \u2014 {esc}</h1>" in page


def test_wall_routes_429_when_the_limiter_refuses(tmp_path):
    class _Refuse:
        enabled = True

        def allow(self, key, cost=1.0):
            return False

    wall = WallStore(str(tmp_path / "w.db"), max_age_seconds=86400, feed_size=100)
    api = DMPHttpApi(
        InMemoryDNSStore(),
        host="127.0.0.1",
        port=_free_port(),
        wall_store=wall,
        wall_policy=WallPolicy(),
        wall_zone=ZONE,
    )
    api.rate_limiter = _Refuse()
    api.start()
    try:
        for p in ("/v1/wall", "/v1/wall/policy", "/wall"):
            r = requests.get(_base(api) + p, timeout=5)
            assert r.status_code == 429, p
            assert r.json() == {"error": "rate limit exceeded"}
    finally:
        api.stop()
        wall.close()
