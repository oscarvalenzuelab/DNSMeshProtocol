import os
import sqlite3
import threading

import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.wall import WallPost, wall_rrset_name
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
    assert s.index_wires("example.com", NOW) == [wc]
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
    assert s.index_wires("example.com", NOW) == [wl]
    older, wo = _mk(3, NOW - 10)
    s.add_local(older, wo, NOW)
    assert s.index_wires("example.com", NOW) == [wl, wo]
    assert s.index_wires("example.com", NOW, byte_budget=len(wl) + len(wo) - 1) == [wl]


def test_delete_local_checks_author(make):
    s = make()
    p, w = _mk(1, NOW)
    s.add_local(p, w, NOW)
    assert s.delete_local("mallory", "example.com", w) is False
    assert s.delete_local("alice", "other.test", w) is False
    assert len(s.list_feed(NOW)) == 1
    assert s.delete_local("alice", "example.com", w) is True
    assert s.list_feed(NOW) == []


def test_count_local_since(make):
    # Counted by when the node received the post, not the post's own ts.
    s = make(max_age_seconds=10**6)
    for i, off in enumerate((10, 5, 90000), start=1):
        p, w = _mk(i, NOW - off)
        s.add_local(p, w, NOW - off)
    assert s.count_local_since("alice", "example.com", NOW - 86400) == 2


def test_backdated_posts_still_count(make):
    s = make(max_age_seconds=10**6)
    for i in range(1, 4):
        p, w = _mk(i, NOW - 2 * 86400)
        s.add_local(p, w, NOW)
    assert s.count_local_since("alice", "example.com", NOW - 86400) == 3


def test_add_local_batch_enforces_limit_atomically(make):
    s = make()
    batch = [_mk(i, NOW - 5) for i in range(1, 4)]
    assert not s.add_local_batch("alice", "example.com", batch, NOW, daily_limit=2)
    assert s.list_feed(NOW) == []
    assert s.count_local_since("alice", "example.com", NOW - 86400) == 0
    assert s.add_local_batch("alice", "example.com", batch[:2], NOW, daily_limit=2)
    # Re-sending posts already stored adds nothing and costs nothing.
    assert s.add_local_batch("alice", "example.com", batch[:2], NOW, daily_limit=2)
    assert not s.add_local_batch("alice", "example.com", batch, NOW, daily_limit=2)
    assert len(s.list_feed(NOW)) == 2


def test_add_local_batch_applies_deletes_in_same_transaction(make):
    s = make()
    a, wa = _mk(1, NOW - 5)
    b, wb = _mk(2, NOW - 4)
    assert s.add_local_batch("alice", "example.com", [(a, wa)], NOW, daily_limit=1)
    # Refused batch: the delete is not applied either.
    assert not s.add_local_batch(
        "alice", "example.com", [(b, wb)], NOW, daily_limit=1, deletes=[wa]
    )
    assert [r.wire for r in s.list_feed(NOW)] == [wa]
    assert s.add_local_batch(
        "alice", "example.com", [], NOW, daily_limit=1, deletes=[wa]
    )
    assert s.list_feed(NOW) == []


def test_add_local_batch_rejects_foreign_post(make):
    s = make()
    p, w = _mk(1, NOW - 5, username="bob")
    with pytest.raises(ValueError):
        s.add_local_batch("alice", "example.com", [(p, w)], NOW, daily_limit=5)
    assert s.list_feed(NOW) == []


def test_add_local_batch_concurrent_threads_respect_limit(make):
    s = make(feed_size=100)
    barrier = threading.Barrier(8)

    def worker(t):
        barrier.wait()
        for j in range(5):
            p, w = _mk(t * 5 + j + 1, NOW - 5)
            s.add_local_batch("alice", "example.com", [(p, w)], NOW, daily_limit=20)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(s.list_feed(NOW)) == 20
    assert s.count_local_since("alice", "example.com", NOW - 86400) == 20


def test_store_is_zone_scoped(make):
    s = make()
    a, wa = _mk(1, NOW - 5, zone="a.test")
    b, wb = _mk(2, NOW - 4, zone="b.test")
    assert s.add_local_batch("alice", "a.test", [(a, wa)], NOW, daily_limit=1)
    assert s.add_local_batch("alice", "b.test", [(b, wb)], NOW, daily_limit=1)
    assert s.index_wires("a.test", NOW) == [wa]
    assert s.index_wires("b.test", NOW) == [wb]
    assert s.local_wires_for("alice", "a.test", NOW) == [wa]
    assert s.count_local_since("alice", "a.test", NOW - 86400) == 1
    owner_a = wall_rrset_name("alice", "a.test")
    assert s.local_author_for_owner(owner_a, "a.test") == "alice"
    assert s.local_author_for_owner(owner_a.upper() + ".", "a.test") == "alice"
    assert s.local_author_for_owner(owner_a, "b.test") is None
    assert s.delete_local("alice", "b.test", wa) is False
    assert s.local_wires_for("alice", "a.test", NOW) == [wa]


def test_owner_lookup_is_indexed(make):
    s = make()
    cols = {r[1] for r in s._conn.execute("PRAGMA table_info(posts)")}
    assert "owner" in cols
    indexed = set()
    for idx in s._conn.execute("PRAGMA index_list(posts)").fetchall():
        info = s._conn.execute(f"PRAGMA index_info({idx[1]})").fetchall()
        if info and info[0][2] == "owner":
            indexed.add(idx[1])
    assert indexed


def test_v2_database_is_rebuilt(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE posts (post_id TEXT)")
    conn.execute("CREATE TABLE post_log (username TEXT NOT NULL, ts INTEGER)")
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()
    s = WallStore(path, max_age_seconds=1000, feed_size=50)
    try:
        p, w = _mk(1, NOW - 5)
        assert s.add_local_batch("alice", "example.com", [(p, w)], NOW, daily_limit=1)
        assert s._conn.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        s.close()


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
    assert s.count_local_since("alice", "example.com", NOW - 86400) == 3


def test_absence_rule_uses_present_set_when_given(make):
    s = make()
    a, wa = _mk(1, NOW - 300, username="alice", zone="peer.test")
    b, wb = _mk(2, NOW - 100, username="bob", zone="peer.test")
    s.ingest_remote("peer.test", [(a, wa), (b, wb)], NOW)
    # bob's post was served but could not be checked this time: only alice's
    # is (re)inserted, bob's must not be treated as deleted.
    present = {
        ("alice", "peer.test", a.post_id_hex),
        ("bob", "peer.test", b.post_id_hex),
    }
    s.ingest_remote("peer.test", [(a, wa)], NOW, present=present)
    assert {r.post_id for r in s.list_feed(NOW)} == {a.post_id_hex, b.post_id_hex}


def test_present_entries_are_not_inserted(make):
    s = make()
    a, wa = _mk(1, NOW - 300, username="alice", zone="peer.test")
    b, _ = _mk(2, NOW - 100, username="bob", zone="peer.test")
    present = {
        ("alice", "peer.test", a.post_id_hex),
        ("bob", "peer.test", b.post_id_hex),
    }
    assert s.ingest_remote("peer.test", [(a, wa)], NOW, present=present) == 1
    assert [r.post_id for r in s.list_feed(NOW)] == [a.post_id_hex]


def test_absence_rule_can_be_skipped(make):
    s = make()
    a, wa = _mk(1, NOW - 300, username="bob", zone="peer.test")
    b, wb = _mk(2, NOW - 100, username="bob", zone="peer.test")
    s.ingest_remote("peer.test", [(a, wa), (b, wb)], NOW)
    s.ingest_remote("peer.test", [(a, wa)], NOW, apply_absence=False)
    assert len(s.list_feed(NOW)) == 2


def _stored(s):
    return s._conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0]


def test_remote_flood_never_sweeps_local_posts(make, tmp_path):
    """A peer serving many future-dated posts must not push this node's own
    posts out of its store, its per-author answer or its index."""
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(feed_size=3, max_age_seconds=30 * 86400, blocklist_path=str(bl))
    home = "home.example"
    lp, lw = _mk(1, NOW - 60, username="alice", zone=home)
    s.add_local(lp, lw, NOW)
    evil = [
        _mk(10 + i, NOW + 299, username=f"spam{i}", zone="evil.example")
        for i in range(50)
    ]
    s.ingest_remote("evil.example", evil, NOW)
    other = [
        _mk(100 + i, NOW - 3600 - i, username="bob", zone="ok.example")
        for i in range(50)
    ]
    s.ingest_remote("ok.example", other, NOW)
    bl.write_text("".join(f"author:spam{i}@evil.example\n" for i in range(50)))
    s.sweep(NOW)
    assert lp.post_id_hex in [r.post_id for r in s.list_feed(NOW)]
    assert s.local_wires_for("alice", home, NOW) == [lw]
    assert s.index_wires(home, NOW) == [lw]
    assert (
        s._conn.execute(
            "SELECT COUNT(*) FROM posts WHERE origin = 'evil.example'"
        ).fetchone()[0]
        == 0
    )


def test_sweep_never_count_caps_local_posts(make):
    s = make(feed_size=2)
    posts = [_mk(i, NOW - 10 - i) for i in range(1, 6)]
    for p, w in posts:
        s.add_local(p, w, NOW)
    s.sweep(NOW)
    assert len(s.local_wires_for("alice", "example.com", NOW)) == 5
    assert len(s.list_feed(NOW)) == 2


def test_sweep_caps_remote_per_origin_and_overall(make):
    s = make(feed_size=2)
    n = 0
    for o in range(30):
        zone = f"z{o}.test"
        batch = []
        for i in range(3):
            n += 1
            batch.append(_mk(n % 256, NOW - n, username=f"u{n}", zone=zone))
        s.ingest_remote(zone, batch, NOW)
    s.sweep(NOW)
    per_origin = s._conn.execute(
        "SELECT MAX(c) FROM (SELECT COUNT(*) c FROM posts GROUP BY origin)"
    ).fetchone()[0]
    assert per_origin == 2
    assert _stored(s) == 2 * 25


def test_sweep_deletes_blocked_rows(make, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(blocklist_path=str(bl))
    a, wa = _mk(1, NOW - 5, username="bob", zone="peer.test")
    b, wb = _mk(2, NOW - 4, username="carol", zone="peer.test")
    s.ingest_remote("peer.test", [(a, wa), (b, wb)], NOW)
    bl.write_text(f"author:bob@peer.test\n{b.post_id_hex}\n")
    s.sweep(NOW)
    assert _stored(s) == 0


def test_zone_block_hides_by_origin_or_author_zone(make, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("zone:Bad.Test.\n")
    s = make(blocklist_path=str(bl))
    by_zone, w1 = _mk(1, NOW - 5, username="bob", zone="bad.test")
    # Served by bad.test but naming good.test: hidden by its origin.
    by_origin, w2 = _mk(2, NOW - 4, username="carol", zone="good.test")
    fine, w3 = _mk(3, NOW - 3, username="dave", zone="good.test")
    s.ingest_remote("bad.test", [(by_zone, w1)], NOW)
    s.ingest_remote("bad.test", [(by_origin, w2)], NOW, apply_absence=False)
    s.ingest_remote("good.test", [(fine, w3)], NOW)
    assert s.is_zone_blocked("bad.test")
    assert s.is_blocked(by_zone)
    assert [r.post_id for r in s.list_feed(NOW)] == [fine.post_id_hex]


def test_max_age_is_readable(make):
    assert make(max_age_seconds=1234).max_age_seconds == 1234


def test_ingest_remote_rolls_back_on_error(make):
    s = make()
    good, wg = _mk(1, NOW - 5, username="bob", zone="peer.test")
    bad, wb = _mk(2, NOW - 4, username="bob", zone="peer.test")
    bad = WallPost(
        post_id=bad.post_id,
        ts="not a number",
        username=bad.username,
        zone=bad.zone,
        ed25519_spk=bad.ed25519_spk,
        text=bad.text,
    )
    with pytest.raises(ValueError):
        s.ingest_remote("peer.test", [(good, wg), (bad, wb)], NOW)
    # A later commit on the same connection must not carry the half batch.
    lp, lw = _mk(3, NOW - 3)
    s.add_local(lp, lw, NOW)
    assert [r.post_id for r in s.list_feed(NOW)] == [lp.post_id_hex]


def test_local_wires_for_is_byte_bounded(make):
    s = make(feed_size=50)
    text = "\U0001f600" * 280
    for i in range(50):
        p, w = _mk(i + 1, NOW - i, text=text)
        s.add_local(p, w, NOW)
    wires = s.local_wires_for("alice", "example.com", NOW)
    assert wires
    assert sum(len(w) for w in wires) <= 48000


def test_blocked_local_post_is_hidden_not_deleted(make, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(blocklist_path=str(bl))
    p, w = _mk(1, NOW - 5)
    s.add_local(p, w, NOW)
    bl.write_text(p.post_id_hex + "\n")
    s.sweep(NOW)
    assert s.list_feed(NOW) == []
    assert s.local_wires_for("alice", "example.com", NOW) == []
    assert s.index_wires("example.com", NOW) == []
    bl.write_text("")
    s.sweep(NOW)
    assert [r.post_id for r in s.list_feed(NOW)] == [p.post_id_hex]
    assert s.local_wires_for("alice", "example.com", NOW) == [w]
    assert s.index_wires("example.com", NOW) == [w]


def test_ingest_enforces_per_origin_cap(make):
    s = make(feed_size=2)
    batch = [
        _mk(i, NOW - 100 + i, username="bob", zone="peer.test") for i in range(1, 6)
    ]
    s.ingest_remote("peer.test", batch, NOW)
    kept = s._conn.execute("SELECT post_id FROM posts ORDER BY ts DESC").fetchall()
    assert [k[0] for k in kept] == [batch[4][0].post_id_hex, batch[3][0].post_id_hex]


def test_ingest_enforces_overall_cap_and_spares_local(make):
    s = make(feed_size=2)
    local = [_mk(200 + i, NOW - 900 - i) for i in range(5)]
    for p, w in local:
        s.add_local(p, w, NOW)
    n = 0
    for o in range(30):
        zone = f"z{o}.test"
        batch = []
        for _ in range(3):
            n += 1
            batch.append(_mk(n % 200, NOW - n, username=f"u{n}", zone=zone))
        s.ingest_remote(zone, batch, NOW)
    remote = s._conn.execute("SELECT COUNT(*) FROM posts WHERE local = 0").fetchone()[0]
    assert remote == 2 * 25
    assert len(s.local_wires_for("alice", "example.com", NOW)) == 5


def test_qualified_block_entry_hides_only_that_row(make, tmp_path):
    bl = tmp_path / "block.txt"
    mine, wm = _mk(7, NOW - 5)
    theirs, wt = _mk(7, NOW - 4, username="mallory", zone="peer.test")
    assert mine.post_id_hex == theirs.post_id_hex
    bl.write_text(f"post:Mallory@Peer.Test.:{theirs.post_id_hex.upper()}\n")
    s = make(blocklist_path=str(bl))
    s.add_local(mine, wm, NOW)
    s.ingest_remote("peer.test", [(theirs, wt)], NOW)
    assert [r.author for r in s.list_feed(NOW)] == ["alice@example.com"]
    assert s.is_blocked(theirs, origin="peer.test")
    assert not s.is_blocked(mine)


def test_bare_block_id_still_hides_every_row_with_it(make, tmp_path):
    bl = tmp_path / "block.txt"
    mine, wm = _mk(7, NOW - 5)
    theirs, wt = _mk(7, NOW - 4, username="mallory", zone="peer.test")
    bl.write_text(f"{theirs.post_id_hex}\n")
    s = make(blocklist_path=str(bl))
    s.add_local(mine, wm, NOW)
    s.ingest_remote("peer.test", [(theirs, wt)], NOW)
    assert s.list_feed(NOW) == []


class _PausingConn:
    """Forwards to a sqlite connection; on the first quota read, runs
    ``on_count`` before returning, to interleave a second writer."""

    def __init__(self, conn, on_count):
        self._conn = conn
        self._on_count = on_count

    def execute(self, sql, *args):
        out = self._conn.execute(sql, *args)
        if "COUNT(*) FROM post_log" in sql and self._on_count is not None:
            hook, self._on_count = self._on_count, None
            hook()
        return out

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_add_local_batch_limit_holds_across_two_stores(make):
    a = make()
    b = make()
    pa, wa = _mk(1, NOW - 5)
    pb, wb = _mk(2, NOW - 4)
    results = {}

    def other():
        results["b"] = b.add_local_batch(
            "alice", "example.com", [(pb, wb)], NOW, daily_limit=1
        )

    t = threading.Thread(target=other)

    def interleave():
        t.start()
        # Give the second store time to commit if nothing stops it.
        t.join(timeout=1.0)

    real = a._conn
    a._conn = _PausingConn(real, interleave)
    try:
        results["a"] = a.add_local_batch(
            "alice", "example.com", [(pa, wa)], NOW, daily_limit=1
        )
    finally:
        a._conn = real
    t.join(timeout=10)
    assert sorted(results.values()) == [False, True]
    assert a.count_local_since("alice", "example.com", NOW - 86400) == 1
    assert len(a.list_feed(NOW)) == 1


def test_blocklist_change_applies_at_read_time(make, tmp_path, monkeypatch):
    import os

    from dmp.server import wall_store as ws

    monkeypatch.setattr(ws, "_BLOCKLIST_CHECK_SECONDS", 0.0, raising=False)
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(blocklist_path=str(bl))
    p, w = _mk(1, NOW - 5)
    s.add_local(p, w, NOW)
    assert len(s.list_feed(NOW)) == 1
    bl.write_text(f"{p.post_id_hex}\n")
    st = os.stat(bl)
    os.utime(bl, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    # No sweep: the read notices the file changed.
    assert s.list_feed(NOW) == []
    assert s.is_blocked(p)
    bl.unlink()
    assert len(s.list_feed(NOW)) == 1


def test_absence_rule_keeps_rows_tied_at_oldest_ts(make):
    s = make()
    a, wa = _mk(1, NOW - 100, username="bob", zone="peer.test")
    b, wb = _mk(2, NOW - 100, username="bob", zone="peer.test")
    c, wc = _mk(3, NOW - 50, username="bob", zone="peer.test")
    d, wd = _mk(4, NOW - 50, username="bob", zone="peer.test")
    s.ingest_remote("peer.test", [(a, wa), (b, wb), (c, wc), (d, wd)], NOW)
    # a rolled off the origin's index; it shares the oldest served ts.
    # c was deleted; it is newer than the oldest served ts.
    s.ingest_remote("peer.test", [(b, wb), (d, wd)], NOW)
    ids = {r.post_id for r in s.list_feed(NOW)}
    assert ids == {a.post_id_hex, b.post_id_hex, d.post_id_hex}


def test_add_local_batch_conflicting_wires_in_one_batch_refused(make):
    s = make()
    p1, w1 = _mk(1, NOW - 5, text="first")
    p2, w2 = _mk(1, NOW - 5, text="second")
    assert w1 != w2
    assert not s.add_local_batch(
        "alice", "example.com", [(p1, w1), (p2, w2)], NOW, daily_limit=5
    )
    assert s.list_feed(NOW) == []
    # The same wire twice is an idempotent retry.
    assert s.add_local_batch(
        "alice", "example.com", [(p1, w1), (p1, w1)], NOW, daily_limit=5
    )
    assert [r.wire for r in s.list_feed(NOW)] == [w1]


def test_add_local_batch_conflict_with_stored_row_refused(make):
    s = make()
    p1, w1 = _mk(1, NOW - 5, text="first")
    p2, w2 = _mk(1, NOW - 5, text="second")
    q, wq = _mk(2, NOW - 5)
    assert s.add_local_batch("alice", "example.com", [(p1, w1)], NOW, daily_limit=5)
    assert not s.add_local_batch(
        "alice", "example.com", [(q, wq), (p2, w2)], NOW, daily_limit=5
    )
    assert [r.wire for r in s.list_feed(NOW)] == [w1]
    assert s.add_local_batch("alice", "example.com", [(p1, w1)], NOW, daily_limit=5)


def test_reused_remote_id_replaces_stored_wire_for_that_origin_only(make):
    s = make()
    a, wa = _mk(9, NOW - 50, username="bob", zone="peer.test", text="deleted")
    b, wb = _mk(9, NOW - 40, username="bob", zone="peer.test", text="corrected")
    s.ingest_remote("peer.test", [(a, wa)], NOW)
    # Another origin cannot overwrite peer.test's row.
    s.ingest_remote("other.test", [(b, wb)], NOW)
    assert [r.text for r in s.list_feed(NOW)] == ["deleted"]
    s.ingest_remote("peer.test", [(b, wb)], NOW)
    rows = s.list_feed(NOW)
    assert [(r.text, r.wire, r.ts) for r in rows] == [("corrected", wb, NOW - 40)]


def test_reused_remote_id_never_replaces_local_row(make):
    s = make()
    a, wa = _mk(9, NOW - 50, text="mine")
    b, wb = _mk(9, NOW - 40, text="theirs")
    s.add_local(a, wa, NOW)
    s.ingest_remote("example.com", [(b, wb)], NOW)
    assert [r.wire for r in s.list_feed(NOW)] == [wa]


def _fail_path(monkeypatch, path, *, stat=True):
    import builtins

    real_open, real_stat = builtins.open, os.stat

    def bad_open(file, *a, **kw):
        if str(file) == str(path):
            raise PermissionError(13, "Permission denied", str(file))
        return real_open(file, *a, **kw)

    def bad_stat(file, *a, **kw):
        if str(file) == str(path):
            raise PermissionError(13, "Permission denied", str(file))
        return real_stat(file, *a, **kw)

    monkeypatch.setattr(builtins, "open", bad_open)
    if stat:
        monkeypatch.setattr(os, "stat", bad_stat)


def test_blocklist_permission_error_keeps_previous_list(make, tmp_path, monkeypatch):
    from dmp.server import wall_store as ws

    monkeypatch.setattr(ws, "_BLOCKLIST_CHECK_SECONDS", 0.0)
    bl = tmp_path / "block.txt"
    p, w = _mk(1, NOW - 5)
    bl.write_text(p.post_id_hex + "\n")
    s = make(blocklist_path=str(bl))
    s.add_local(p, w, NOW)
    with monkeypatch.context() as m:
        _fail_path(m, bl)
        s.sweep(NOW)
        assert s.list_feed(NOW) == []
    assert s.list_feed(NOW) == []


def test_blocklist_failed_read_is_retried(make, tmp_path, monkeypatch):
    from dmp.server import wall_store as ws

    monkeypatch.setattr(ws, "_BLOCKLIST_CHECK_SECONDS", 0.0)
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(blocklist_path=str(bl))
    p, w = _mk(1, NOW - 5)
    s.add_local(p, w, NOW)
    bl.write_text(p.post_id_hex + "\n")
    with monkeypatch.context() as m:
        # The file changed but cannot be opened: the old list stays.
        _fail_path(m, bl, stat=False)
        assert len(s.list_feed(NOW)) == 1
    # Readable again, unchanged on disk: the next read loads it.
    assert s.list_feed(NOW) == []


def test_blocklist_removed_file_clears_list(make, tmp_path, monkeypatch):
    from dmp.server import wall_store as ws

    monkeypatch.setattr(ws, "_BLOCKLIST_CHECK_SECONDS", 0.0)
    bl = tmp_path / "block.txt"
    p, w = _mk(1, NOW - 5)
    bl.write_text(p.post_id_hex + "\n")
    s = make(blocklist_path=str(bl))
    s.add_local(p, w, NOW)
    assert s.list_feed(NOW) == []
    bl.unlink()
    s.sweep(NOW)
    assert len(s.list_feed(NOW)) == 1


def test_ingest_rechecks_block_list(make, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(blocklist_path=str(bl))
    a, wa = _mk(1, NOW - 5, username="bob", zone="peer.test")
    bl.write_text("zone:peer.test\n")
    st = os.stat(bl)
    os.utime(bl, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    # Within the read throttle window, but ingest checks the file itself.
    s.ingest_remote("peer.test", [(a, wa)], NOW)
    assert _stored(s) == 0


def test_ingest_drops_blocked_rows_before_capping(make, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(feed_size=2, blocklist_path=str(bl))
    a, wa = _mk(1, NOW - 10, username="bob", zone="peer.test")
    b, wb = _mk(2, NOW - 20, username="bob", zone="peer.test")
    c, wc = _mk(3, NOW - 30, username="bob", zone="peer.test")
    s.ingest_remote("peer.test", [(a, wa), (b, wb)], NOW, apply_absence=False)
    bl.write_text(f"post:bob@peer.test:{a.post_id_hex}\n")
    st = os.stat(bl)
    os.utime(bl, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
    s.ingest_remote("peer.test", [(c, wc)], NOW, apply_absence=False)
    ids = {r[0] for r in s._conn.execute("SELECT post_id FROM posts").fetchall()}
    assert ids == {b.post_id_hex, c.post_id_hex}


class _FetchSpy:
    """Counts rows the store pulls out of sqlite."""

    def __init__(self, conn):
        self._conn = conn
        self.rows = 0

    def execute(self, sql, *args):
        cur = self._conn.execute(sql, *args)
        spy = self

        class _Cur:
            def fetchall(self):
                out = cur.fetchall()
                spy.rows += len(out)
                return out

            def fetchone(self):
                out = cur.fetchone()
                spy.rows += out is not None
                return out

            def __iter__(self):
                for row in cur:
                    spy.rows += 1
                    yield row

            def __getattr__(self, name):
                return getattr(cur, name)

        return _Cur()

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _bulk_local(s, n, zone="example.com"):
    s._conn.executemany(
        "INSERT INTO posts (post_id, username, zone, owner, origin, ts, text, "
        "wire, received_at, local) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
        [
            (
                f"{i:032x}",
                f"u{i % 7}",
                zone,
                wall_rrset_name(f"u{i % 7}", zone),
                zone,
                NOW - 1 - (i // 3),
                f"t{i}",
                f"w{i:06d}",
                NOW,
            )
            for i in range(n)
        ],
    )
    s._conn.commit()


def test_feed_and_index_reads_are_bounded(make):
    s = make(max_age_seconds=100000)
    _bulk_local(s, 5000)
    expected = s._conn.execute(
        "SELECT post_id FROM posts ORDER BY ts DESC, post_id DESC LIMIT 50"
    ).fetchall()
    real = s._conn
    spy = _FetchSpy(real)
    s._conn = spy
    try:
        feed = s.list_feed(NOW)
        assert [r.post_id for r in feed] == [e[0] for e in expected]
        assert spy.rows <= 500
        spy.rows = 0
        assert len(s.index_wires("example.com", NOW)) == 50
        assert spy.rows <= 500
        spy.rows = 0
        wires = s.local_wires_for(
            "u0",
            "example.com",
            NOW,
        )
        assert wires and spy.rows <= 2000
    finally:
        s._conn = real


def test_paged_reads_skip_blocked_and_keep_ties(make, tmp_path, monkeypatch):
    from dmp.server import wall_store as ws

    monkeypatch.setattr(ws, "_READ_BATCH", 3, raising=False)
    bl = tmp_path / "block.txt"
    bl.write_text("author:u0@example.com\nauthor:u1@example.com\n")
    s = make(max_age_seconds=100000, feed_size=10, blocklist_path=str(bl))
    _bulk_local(s, 200)
    # Several authors share the same (ts, post_id): only ts ties here,
    # plus two rows with an identical (ts, post_id) from different authors.
    s._conn.execute(
        "INSERT INTO posts VALUES (?, 'zz', 'example.com', 'o', 'example.com', "
        "?, 'tie', 'wtie', ?, 1)",
        (f"{2:032x}", NOW - 1, NOW),
    )
    s._conn.commit()
    expected = [
        (r[0], r[1])
        for r in s._conn.execute(
            "SELECT post_id, username FROM posts "
            "WHERE username NOT IN ('u0', 'u1') "
            "ORDER BY ts DESC, post_id DESC, rowid DESC LIMIT 10"
        ).fetchall()
    ]
    got = [(r.post_id, r.author.split("@")[0]) for r in s.list_feed(NOW)]
    assert got == expected


class _SqlSpy:
    """Records every statement and its arguments."""

    def __init__(self, conn):
        self._conn = conn
        self.seen = []

    def execute(self, sql, *args):
        self.seen.append((sql, args[0] if args else ()))
        return self._conn.execute(sql, *args)

    def executemany(self, sql, rows):
        self.seen.append((sql, None))
        return self._conn.executemany(sql, rows)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_paged_reads_seek_the_page_index(make, tmp_path, monkeypatch):
    from dmp.server import wall_store as ws

    monkeypatch.setattr(ws, "_READ_BATCH", 3)
    s = make(max_age_seconds=100000, feed_size=10)
    _bulk_local(s, 50)
    real = s._conn
    spy = _SqlSpy(real)
    s._conn = spy
    try:
        s.list_feed(NOW)
        s.index_wires("example.com", NOW)
        s.local_wires_for("u3", "example.com", NOW)
    finally:
        s._conn = real
    pages = [(q, a) for q, a in spy.seen if "ORDER BY ts DESC" in q]
    # First and later pages of all three reads.
    assert len(pages) >= 6
    for sql, args in pages:
        plan = " | ".join(r[3] for r in real.execute("EXPLAIN QUERY PLAN " + sql, args))
        assert "posts_page" in plan or "posts_author_page" in plan, plan
        assert "TEMP B-TREE" not in plan, plan
        assert "SCAN posts" not in plan, plan


def test_blocked_cleanup_deletes_by_key_not_rowid(make, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = make(blocklist_path=str(bl))
    a, wa = _mk(1, NOW - 5, username="bob", zone="peer.test")
    s.ingest_remote("peer.test", [(a, wa)], NOW)
    bl.write_text("author:bob@peer.test\n")
    real = s._conn
    spy = _SqlSpy(real)
    s._conn = spy
    try:
        s.sweep(NOW)
    finally:
        s._conn = real
    assert _stored(s) == 0
    deletes = [q for q, _ in spy.seen if q.lstrip().upper().startswith("DELETE")]
    assert any("rowid = ?" in q or "post_id = ?" in q for q in deletes)
    for q in deletes:
        if "rowid = ?" in q:
            assert "local = 0" in q and "post_id = ?" in q, q


def test_existing_v3_database_gets_page_indexes(tmp_path):
    path = str(tmp_path / "wall.db")
    s = WallStore(path, max_age_seconds=1000, feed_size=50)
    p, w = _mk(1, NOW - 5)
    s.add_local(p, w, NOW)
    s._conn.execute("DROP INDEX posts_page")
    s._conn.execute("DROP INDEX posts_author_page")
    s._conn.commit()
    s.close()
    s = WallStore(path, max_age_seconds=1000, feed_size=50)
    try:
        names = {
            r[0]
            for r in s._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        assert {"posts_page", "posts_author_page"} <= names
        assert [r.wire for r in s.list_feed(NOW)] == [w]
    finally:
        s.close()
