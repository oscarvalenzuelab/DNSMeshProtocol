import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.wall import WallPost
from dmp.server.wall_store import WallStore

CRYPTO = DMPCrypto.from_private_bytes(bytes.fromhex("11" * 32))
NOW = 1_800_000_000


def _mk(n, ts, username="alice", zone="example.com", text=None):
    post = WallPost(
        post_id=bytes([n]) * 16,
        ts=ts,
        username=username,
        zone=zone,
        ed25519_spk=CRYPTO.get_signing_public_key_bytes(),
        text=text or f"post {n}",
    )
    return post, post.sign(CRYPTO)


@pytest.fixture
def make(tmp_path):
    stores = []

    def _make(**kw):
        kw.setdefault("max_age_seconds", 1000)
        kw.setdefault("feed_size", 50)
        s = WallStore(str(tmp_path / "wall.db"), **kw)
        stores.append(s)
        return s

    yield _make
    for s in stores:
        s.close()


def test_add_local_is_idempotent(make):
    s = make()
    p, w = _mk(1, NOW)
    s.add_local(p, w, NOW)
    s.add_local(p, w, NOW)
    assert len(s.list_feed(NOW)) == 1


def test_feed_drops_posts_older_than_max_age(make):
    s = make(max_age_seconds=100)
    old, wo = _mk(1, NOW - 101)
    new, wn = _mk(2, NOW - 99)
    s.add_local(old, wo, NOW)
    s.add_local(new, wn, NOW)
    s.sweep(NOW)
    assert [r.post_id for r in s.list_feed(NOW)] == [new.post_id_hex]


def test_feed_keeps_newest_n(make):
    s = make(feed_size=3)
    posts = [_mk(i, NOW - 50 + i) for i in range(1, 6)]
    for p, w in posts:
        s.add_local(p, w, NOW)
    s.sweep(NOW)
    assert [r.post_id for r in s.list_feed(NOW)] == [
        posts[i][0].post_id_hex for i in (4, 3, 2)
    ]


def test_blocked_post_and_author_hidden(make, tmp_path):
    bl = tmp_path / "block.txt"
    a, wa = _mk(1, NOW - 5)
    b, wb = _mk(2, NOW - 4, username="bob", zone="peer.test")
    c, wc = _mk(3, NOW - 3)
    bl.write_text(f"# note\n{a.post_id_hex}\nauthor:bob@peer.test\n")
    s = make(blocklist_path=str(bl))
    s.add_local(a, wa, NOW)
    s.add_local(b, wb, NOW)
    s.add_local(c, wc, NOW)
    assert [r.post_id for r in s.list_feed(NOW)] == [c.post_id_hex]
    assert s.index_wires(NOW) == [wc]
    assert s.is_blocked(a) and s.is_blocked(b) and not s.is_blocked(c)
    bl.write_text("author:bob@peer.test\n")
    s.sweep(NOW)
    assert a.post_id_hex in [r.post_id for r in s.list_feed(NOW)]
    assert b.post_id_hex not in [r.post_id for r in s.list_feed(NOW)]


def test_reingest_of_blocked_post_stays_hidden(make, tmp_path):
    bl = tmp_path / "block.txt"
    p, w = _mk(1, NOW - 5, username="bob", zone="peer.test")
    bl.write_text(p.post_id_hex + "\n")
    s = make(blocklist_path=str(bl))
    s.ingest_remote("peer.test", [(p, w)], NOW)
    s.ingest_remote("peer.test", [(p, w)], NOW)
    assert s.list_feed(NOW) == []


def test_index_is_local_only_and_byte_bounded(make):
    s = make()
    loc, wl = _mk(1, NOW - 5)
    rem, wr = _mk(2, NOW - 4, username="bob", zone="peer.test")
    s.add_local(loc, wl, NOW)
    s.ingest_remote("peer.test", [(rem, wr)], NOW)
    assert s.index_wires(NOW) == [wl]
    older, wo = _mk(3, NOW - 10)
    s.add_local(older, wo, NOW)
    assert s.index_wires(NOW) == [wl, wo]
    assert s.index_wires(NOW, byte_budget=len(wl) + len(wo) - 1) == [wl]


def test_delete_local_checks_author(make):
    s = make()
    p, w = _mk(1, NOW)
    s.add_local(p, w, NOW)
    assert s.delete_local("mallory", w) is False
    assert len(s.list_feed(NOW)) == 1
    assert s.delete_local("alice", w) is True
    assert s.list_feed(NOW) == []


def test_count_local_since(make):
    s = make(max_age_seconds=10**6)
    for i, off in enumerate((10, 5, 90000), start=1):
        p, w = _mk(i, NOW - off)
        s.add_local(p, w, NOW)
    assert s.count_local_since("alice", NOW - 86400) == 2


def test_absence_rule_removes_deleted_keeps_older(make):
    s = make()
    a, wa = _mk(1, NOW - 300, username="bob", zone="peer.test")
    b, wb = _mk(2, NOW - 200, username="bob", zone="peer.test")
    c, wc = _mk(3, NOW - 100, username="bob", zone="peer.test")
    assert s.ingest_remote("peer.test", [(a, wa), (b, wb), (c, wc)], NOW) == 3
    s.ingest_remote("peer.test", [(a, wa), (c, wc)], NOW)
    ids = {r.post_id for r in s.list_feed(NOW)}
    assert ids == {a.post_id_hex, c.post_id_hex}
    s.ingest_remote("peer.test", [(c, wc)], NOW)
    ids = {r.post_id for r in s.list_feed(NOW)}
    assert ids == {a.post_id_hex, c.post_id_hex}
    s.ingest_remote("peer.test", [], NOW)
    assert len(s.list_feed(NOW)) == 2


def test_bad_blocklist_bytes_do_not_raise(make, tmp_path):
    bl = tmp_path / "block.txt"
    p, w = _mk(1, NOW - 5)
    bl.write_text(p.post_id_hex + "\n")
    s = make(blocklist_path=str(bl))
    s.add_local(p, w, NOW)
    assert s.list_feed(NOW) == []
    bl.write_bytes(b"\xff\xfe\x00bad\n")
    s.sweep(NOW)
    assert s.list_feed(NOW) == []  # previous entries kept
    bad = tmp_path / "bad2.txt"
    bad.write_bytes(b"\xff\xfe\n")
    make(blocklist_path=str(bad))  # constructor does not raise


def test_blocklist_path_is_directory_does_not_raise(make, tmp_path):
    d = tmp_path / "adir"
    d.mkdir()
    s = make(blocklist_path=str(d))
    p, w = _mk(1, NOW - 5)
    s.add_local(p, w, NOW)
    s.sweep(NOW)
    assert len(s.list_feed(NOW)) == 1


def test_missing_blocklist_is_empty(make, tmp_path):
    s = make(blocklist_path=str(tmp_path / "nope.txt"))
    p, w = _mk(1, NOW - 5)
    s.add_local(p, w, NOW)
    s.sweep(NOW)
    assert len(s.list_feed(NOW)) == 1


def test_same_post_id_from_two_authors_both_kept(make):
    s = make()
    a, wa = _mk(7, NOW - 30, username="alice", zone="a.test")
    m, wm = _mk(7, NOW - 40, username="mallory", zone="b.test")
    assert a.post_id == m.post_id
    s.ingest_remote("a.test", [(a, wa)], NOW)
    s.ingest_remote("b.test", [(m, wm)], NOW)
    assert {r.author for r in s.list_feed(NOW)} == {"alice@a.test", "mallory@b.test"}
    s.ingest_remote("b.test", [(m, wm)], NOW)
    assert len(s.list_feed(NOW)) == 2
    # b.test now serves only an older post: absence rule drops m, not alice.
    other, wo = _mk(8, NOW - 45, username="mallory", zone="b.test")
    s.ingest_remote("b.test", [(other, wo)], NOW)
    rows = s.list_feed(NOW)
    assert {(r.author, r.post_id) for r in rows} == {
        ("alice@a.test", a.post_id_hex),
        ("mallory@b.test", other.post_id_hex),
    }


def test_daily_count_survives_pruning(make):
    s = make(feed_size=2)
    for i in range(1, 4):
        p, w = _mk(i, NOW - 10 + i)
        s.add_local(p, w, NOW)
    s.sweep(NOW)
    assert len(s.list_feed(NOW)) == 2
    assert s.count_local_since("alice", NOW - 86400) == 3
