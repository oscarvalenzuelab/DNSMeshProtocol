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


def test_home_page_escapes_text(wall_api):
    api, wall = wall_api
    _add(wall, 1, "alice", '<script>alert(1)</script> & "q"', int(time.time()))
    r = requests.get(_base(api) + "/", timeout=5)
    assert r.status_code == 200
    assert r.headers["Content-Type"] == "text/html; charset=utf-8"
    assert (
        r.headers["Content-Security-Policy"]
        == "default-src 'none'; style-src 'unsafe-inline'"
    )
    assert "&lt;script&gt;" in r.text
    assert "<script>alert" not in r.text
    assert "&amp;" in r.text and "&quot;q&quot;" in r.text


def _home(rows, *, zone=ZONE, peers=None, policy=None, self_endpoint=""):
    from dmp.server.home_html import HomePage, WallView, render_home

    return render_home(
        HomePage(
            identity="https://node.example",
            host="node.example",
            zone=zone,
            version="9.9.9",
            now=1000,
            self_endpoint=self_endpoint,
            peers=peers,
            wall=WallView(policy=policy or WallPolicy(), zone=zone, rows=rows),
        )
    )


def test_home_page_escapes_author_and_origin():
    from dmp.server.wall_store import WallRow

    row = WallRow("ab", "<b>x</b>@z", "<i>o</i>", 1, "t", "w", False)
    page = _home([row], zone="<z>")
    assert "<b>x" not in page and "<i>o" not in page and "<z>" not in page
    assert "&lt;b&gt;x" in page


def test_home_page_keeps_line_breaks(wall_api):
    api, wall = wall_api
    _add(wall, 1, "alice", "a\nb", int(time.time()))
    r = requests.get(_base(api) + "/", timeout=5)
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


def test_root_shows_the_timeline(wall_api):
    api, wall = wall_api
    now = int(time.time())
    _add(wall, 1, "alice", "older post", now - 100)
    _add(wall, 2, "bob", "newer post", now - 10)
    r = requests.get(_base(api) + "/", timeout=5)
    assert r.status_code == 200
    assert 'href="#timeline"' in r.text
    assert r.text.index("newer post") < r.text.index("older post")
    assert f'<strong>bob</strong> <span class="h">@{ZONE}</span>' in r.text
    assert "does not host a public wall" not in r.text


def test_wall_page_moved_to_the_home_page(wall_api):
    api, _ = wall_api
    r = requests.get(_base(api) + "/wall", timeout=5, allow_redirects=False)
    assert r.status_code == 302
    assert r.headers["Location"] == "/#timeline"


def test_root_page_without_wall():
    api = DMPHttpApi(InMemoryDNSStore(), host="127.0.0.1", port=_free_port())
    api.start()
    try:
        r = requests.get(_base(api) + "/", timeout=5)
    finally:
        api.stop()
    assert r.status_code == 200
    assert "does not host a public wall" in r.text
    assert 'href="#timeline"' not in r.text
    assert 'href="/v1/wall"' not in r.text
    assert "Want to post?" not in r.text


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
        assert "does not host a public wall" in r.text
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
        page = requests.get(_base(api) + "/", timeout=5).text
        assert "<dt>Zone</dt>" not in page
        assert "<code></code>" not in page
    finally:
        api.stop()
        wall.close()


def test_wall_routes_return_500_when_the_store_fails(wall_api, monkeypatch, caplog):
    api, wall = wall_api

    def boom(*a, **k):
        raise RuntimeError("disk gone")

    monkeypatch.setattr(wall, "list_feed", boom)
    monkeypatch.setattr(wall, "count_local_since", boom)
    for p in ("/v1/wall", "/v1/wall/policy?user=alice"):
        r = requests.get(_base(api) + p, timeout=5)
        assert r.status_code == 500, p
        assert r.json() == {"error": "internal error"}
        assert "disk gone" not in r.text
    home = requests.get(_base(api) + "/", timeout=5)
    assert home.status_code == 200
    assert "could not be loaded just now" in home.text
    assert "No posts yet" not in home.text
    assert "disk gone" not in home.text
    logged = [
        rec
        for rec in caplog.records
        if rec.name == "dmp.server.http_api"
        and rec.exc_info
        and "wall 500" in rec.getMessage()
    ]
    assert len(logged) == 2
    assert all("disk gone" in str(rec.exc_info[1]) for rec in logged)
    home_logged = [
        rec
        for rec in caplog.records
        if rec.exc_info and "wall feed unreadable for /" in rec.getMessage()
    ]
    assert len(home_logged) == 1


def test_home_page_renderer_escapes_every_field():
    from dmp.server.heartbeat_html import DirectoryRow
    from dmp.server.wall_store import WallRow

    nasty = "<script>x</script>\"'&"
    esc = "&lt;script&gt;x&lt;/script&gt;&quot;&#x27;&amp;"
    row = WallRow("ab", f"{nasty}@{nasty}", nasty, 1, nasty, "w", False)
    peer = DirectoryRow(
        endpoint=f"https://p.example/{nasty}",
        operator_spk_hex=nasty,
        version=nasty,
        ts=990,
    )
    page = _home([row], zone="z.example", peers=[peer])
    assert "<script>" not in page
    assert f"<strong>{esc}</strong>" in page
    assert f'<span class="h">@{esc}</span>' in page
    assert f'<div class="via">via {esc}</div>' in page
    assert f'<div class="text">{esc}</div>' in page
    assert f'<a class="peer" href="https://p.example/{esc}">' in page
    assert f'<td><a href="https://p.example/{esc}">' in page
    assert f"<td>{esc}</td>" in page  # the peer's version
    # its operator key, shortened to the first 8 and last 4 characters
    assert "<td><code>&lt;script&gt;...&gt;&quot;&#x27;&amp;</code></td>" in page


def test_home_page_says_via_only_for_other_nodes():
    from dmp.server.wall_store import WallRow

    own = WallRow("a", f"alice@{ZONE}", ZONE, 990, "mine", "w", True)
    other = WallRow("b", "bob@peer.example", "peer.example", 980, "theirs", "w", False)
    page = _home([own, other])
    assert page.count('<div class="via">') == 1
    assert '<div class="via">via peer.example</div>' in page


def test_home_page_peers_skip_self_and_unsafe_links():
    from dmp.server.heartbeat_html import DirectoryRow

    me = DirectoryRow(
        endpoint="https://node.example", operator_spk_hex="aa", version="1", ts=999
    )
    good = DirectoryRow(
        endpoint="https://peer.example", operator_spk_hex="bb", version="1", ts=900
    )
    bad = DirectoryRow(
        endpoint="javascript:alert(1)", operator_spk_hex="cc", version="1", ts=900
    )
    broken = DirectoryRow(
        endpoint="http://[::1", operator_spk_hex="dd", version="1", ts=900
    )
    page = _home(
        [], peers=[me, good, bad, broken], self_endpoint="https://node.example"
    )
    strip = page.split('aria-label="Peers"', 1)[1].split("</section>", 1)[0]
    assert "node.example" not in strip.replace("peer.example", "")
    assert '<a class="peer" href="https://peer.example">' in strip
    assert 'href="javascript' not in page
    assert strip.count('<span class="peer">') == 2
    assert 'href="http://[::1"' not in page


def test_home_page_empty_and_unreadable_feeds_differ():
    empty = _home([])
    broken = _home(None)
    assert "No posts yet" in empty and "could not be loaded" not in empty
    assert "could not be loaded" in broken and "No posts yet" not in broken


def test_home_page_describes_the_posting_policy():
    nobody = _home([], policy=WallPolicy(posting="nobody"))
    assert "Posting is turned off on this node" in nobody
    assert "Nobody (posts from other nodes still show)" in nobody
    assert "Be the first" not in nobody
    assert "Be the first" in _home([])
    no_zone = _home([], zone="")
    assert "Nobody (this node has no wall zone set)" in no_zone
    assert "Posting is turned off on this node" in no_zone
    assert "Be the first" not in no_zone
    assert "<dd>90 minutes</dd>" in _home([], policy=WallPolicy(max_age_seconds=5400))
    custom = _home(
        [], policy=WallPolicy(max_chars=100, daily_limit=5, max_age_seconds=7200)
    )
    assert "Up to 100 characters" in custom
    assert "5 posts per person" in custom
    assert "<dd>2 hours</dd>" in custom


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
        for p in ("/v1/wall", "/v1/wall/policy", "/"):
            r = requests.get(_base(api) + p, timeout=5, allow_redirects=False)
            assert r.status_code == 429, p
            assert r.json() == {"error": "rate limit exceeded"}
        # The redirect itself does not spend the budget.
        r = requests.get(_base(api) + "/wall", timeout=5, allow_redirects=False)
        assert r.status_code == 302
    finally:
        api.stop()
        wall.close()


def test_home_page_shows_the_operator_key_without_discovery():
    from dmp.server.home_html import HomePage, render_home

    page = render_home(
        HomePage(
            identity="https://node.example",
            host="node.example",
            zone=ZONE,
            version="1",
            now=1,
            operator_spk_hex="ab12cd",
            peers=None,
        )
    )
    assert "<code>ab12cd</code>" in page
    assert "Discovery is off on this node." in page
    assert "heartbeat guide" in page


class _CountingLimiter:
    enabled = True

    def __init__(self):
        self.calls = 0

    def allow(self, key, cost=1.0):
        self.calls += 1
        return True


def test_following_wall_spends_one_rate_check(tmp_path):
    wall = WallStore(str(tmp_path / "w.db"), max_age_seconds=86400, feed_size=100)
    api = DMPHttpApi(
        InMemoryDNSStore(),
        host="127.0.0.1",
        port=_free_port(),
        wall_store=wall,
        wall_policy=WallPolicy(),
        wall_zone=ZONE,
    )
    limiter = _CountingLimiter()
    api.rate_limiter = limiter
    api.start()
    try:
        r = requests.get(_base(api) + "/wall", timeout=5, allow_redirects=False)
        assert r.status_code == 302
        assert limiter.calls == 0
        assert requests.get(_base(api) + "/", timeout=5).status_code == 200
        assert limiter.calls == 1
    finally:
        api.stop()
        wall.close()


def test_wall_404_is_still_rate_limited():
    class _Refuse:
        enabled = True

        def allow(self, key, cost=1.0):
            return False

    api = DMPHttpApi(InMemoryDNSStore(), host="127.0.0.1", port=_free_port())
    api.rate_limiter = _Refuse()
    api.start()
    try:
        r = requests.get(_base(api) + "/wall", timeout=5, allow_redirects=False)
        assert r.status_code == 429
    finally:
        api.stop()
