"""Federation worker: pulls peer zones' wall indexes into the local store.

Everything a peer serves is untrusted. These tests check that only posts
signed by the key in the author's own identity record, for an author of
the zone that served them, ever reach the store, and that one bad peer
cannot stop the worker.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from typing import Dict, List, Optional

import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.identity import identity_domain, make_record
from dmp.core.wall import RECORD_PREFIX, WallPost, wall_index_name
from dmp.server.wall_store import WallStore
from dmp.server.wall_worker import (
    MAX_IDENTITY_LOOKUPS_PER_ZONE,
    MAX_POSTS_PER_ZONE,
    WallWorker,
)
from tests.test_node import node  # noqa: F401  (pytest fixture)

NOW = 1_750_000_000
OWN = "home.test"
PEER = "peer.test"
ALICE = DMPCrypto.from_private_bytes(bytes.fromhex("11" * 32))
MALLORY = DMPCrypto.from_private_bytes(bytes.fromhex("33" * 32))
BOB = DMPCrypto.from_private_bytes(bytes.fromhex("22" * 32))
ALICE2 = DMPCrypto.from_private_bytes(bytes.fromhex("44" * 32))


class FakeReader:
    """TXT values by name; counts queries; raises for names in ``fail``."""

    def __init__(self) -> None:
        self.records: Dict[str, List[str]] = {}
        self.fail: set = set()
        self.calls: List[str] = []

    def query_txt_record(self, name: str) -> Optional[List[str]]:
        self.calls.append(name)
        if name in self.fail:
            raise RuntimeError(f"resolver blew up on {name}")
        vals = self.records.get(name)
        return list(vals) if vals else None


@pytest.fixture
def store(tmp_path):
    s = WallStore(str(tmp_path / "wall.db"), max_age_seconds=2592000, feed_size=50)
    yield s
    s.close()


@pytest.fixture
def reader():
    return FakeReader()


_n = [0]


def _post(crypto, *, username="alice", zone=PEER, ts=NOW - 60, text="hi"):
    _n[0] += 1
    return WallPost(
        post_id=_n[0].to_bytes(16, "big"),
        ts=ts,
        username=username,
        zone=zone,
        ed25519_spk=crypto.get_signing_public_key_bytes(),
        text=text,
    ).sign(crypto)


def _publish_identity(reader, crypto, username="alice", zone=PEER):
    rec = make_record(crypto, username, ts=NOW - 3600)
    reader.records[identity_domain(username, zone)] = [rec.sign(crypto)]


def _worker(store, reader, zones, **kw):
    return WallWorker(store, reader, lambda: list(zones), own_zone=OWN, **kw)


def test_ingests_valid_peer_posts(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [
        _post(ALICE, text="one"),
        _post(ALICE, text="two"),
    ]
    _worker(store, reader, [PEER]).tick_once(NOW)
    feed = store.list_feed(NOW)
    assert sorted(r.text for r in feed) == ["one", "two"]
    assert all(r.origin == "peer.test" for r in feed)
    assert all(r.author == "alice@peer.test" for r in feed)


def test_skips_garbage_but_keeps_good(store, reader):
    _publish_identity(reader, ALICE)
    good = _post(ALICE, text="good")
    reader.records[wall_index_name(PEER)] = [
        "junk",
        RECORD_PREFIX + "!!!not-base64!!!",
        # Signed correctly, but by a key that is not alice's identity key.
        _post(MALLORY, text="forged key"),
        # Alice's real key, but claims an author in a different zone.
        _post(ALICE, zone="other.test", text="wrong zone"),
        good,
    ]
    _publish_identity(reader, ALICE, zone="other.test")
    _worker(store, reader, [PEER]).tick_once(NOW)
    feed = store.list_feed(NOW)
    assert [r.text for r in feed] == ["good"]
    assert feed[0].wire == good


def test_identity_record_for_another_username_is_rejected(store, reader):
    # The identity name for "alice" serves a record whose username is "bob".
    rec = make_record(MALLORY, "bob", ts=NOW - 3600)
    reader.records[identity_domain("alice", PEER)] = [rec.sign(MALLORY)]
    reader.records[wall_index_name(PEER)] = [_post(MALLORY, username="alice")]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert store.list_feed(NOW) == []


def test_future_dated_post_is_dropped(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [
        _post(ALICE, ts=NOW + 301, text="too far ahead"),
        _post(ALICE, ts=NOW + 300, text="at the edge"),
    ]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert [r.text for r in store.list_feed(NOW + 300)] == ["at the edge"]


def test_own_zone_is_not_fetched(store, reader):
    _publish_identity(reader, ALICE, zone=OWN)
    reader.records[wall_index_name(OWN)] = [_post(ALICE, zone=OWN)]
    _worker(store, reader, [OWN.upper() + "."]).tick_once(NOW)
    assert store.list_feed(NOW) == []
    assert wall_index_name(OWN) not in reader.calls


def test_one_failing_zone_does_not_stop_others(store, reader):
    _publish_identity(reader, ALICE, zone="good.test")
    reader.records[wall_index_name("good.test")] = [_post(ALICE, zone="good.test")]
    reader.fail.add(wall_index_name("bad.test"))
    _worker(store, reader, ["bad.test", "good.test"]).tick_once(NOW)
    assert [r.origin for r in store.list_feed(NOW)] == ["good.test"]


def test_zones_provider_failure_does_not_raise(store, reader):
    def boom():
        raise RuntimeError("no zones today")

    w = WallWorker(store, reader, boom, own_zone=OWN)
    assert w.tick_once(NOW) == 0


def test_author_delete_propagates(store, reader):
    _publish_identity(reader, ALICE)
    a = _post(ALICE, ts=NOW - 300, text="A")
    b = _post(ALICE, ts=NOW - 200, text="B")
    c = _post(ALICE, ts=NOW - 100, text="C")
    w = _worker(store, reader, [PEER])
    reader.records[wall_index_name(PEER)] = [a, b, c]
    w.tick_once(NOW)
    assert sorted(r.text for r in store.list_feed(NOW)) == ["A", "B", "C"]
    reader.records[wall_index_name(PEER)] = [a, c]
    w.tick_once(NOW + 10)
    assert sorted(r.text for r in store.list_feed(NOW + 10)) == ["A", "C"]


def test_identity_looked_up_again_only_for_new_posts(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [_post(ALICE), _post(ALICE)]
    w = _worker(store, reader, [PEER])
    w.tick_once(NOW)
    id_name = identity_domain("alice", PEER)
    assert reader.calls.count(id_name) == 1
    assert len(store.list_feed(NOW)) == 2
    # Nothing new: no lookup. A new post: looked up again, even at once.
    w.tick_once(NOW + 100)
    assert reader.calls.count(id_name) == 1
    reader.records[wall_index_name(PEER)].append(_post(ALICE))
    w.tick_once(NOW + 101)
    assert reader.calls.count(id_name) == 2
    assert len(store.list_feed(NOW + 101)) == 3


def test_failed_identity_lookup_retried_on_next_fetch(store, reader):
    reader.records[wall_index_name(PEER)] = [_post(ALICE, text="early")]
    w = _worker(store, reader, [PEER], interval_seconds=300)
    id_name = identity_domain("alice", PEER)
    w.tick_once(NOW)
    assert store.list_feed(NOW) == []
    _publish_identity(reader, ALICE)
    w.tick_once(NOW + 10)
    assert reader.calls.count(id_name) == 2
    assert [r.text for r in store.list_feed(NOW + 10)] == ["early"]


def test_failed_identity_lookup_keeps_stored_posts(store, reader):
    _publish_identity(reader, ALICE)
    _publish_identity(reader, BOB, username="bob")
    a = _post(ALICE, ts=NOW - 300, text="alice")
    b = _post(BOB, username="bob", ts=NOW - 100, text="bob")
    reader.records[wall_index_name(PEER)] = [a, b]
    w = _worker(store, reader, [PEER])
    w.tick_once(NOW)
    assert sorted(r.text for r in store.list_feed(NOW)) == ["alice", "bob"]
    reader.fail.add(identity_domain("bob", PEER))
    w.tick_once(NOW + 10)
    assert sorted(r.text for r in store.list_feed(NOW + 10)) == ["alice", "bob"]


def test_truncated_index_deletes_nothing(store, reader):
    _publish_identity(reader, ALICE)
    a = _post(ALICE, ts=NOW - 300, text="A")
    b = _post(ALICE, ts=NOW - 100, text="B")
    w = _worker(store, reader, [PEER])
    reader.records[wall_index_name(PEER)] = [a, b]
    w.tick_once(NOW)
    # B is gone from what we read, but the peer served more than we read.
    reader.records[wall_index_name(PEER)] = [a] + ["junk"] * MAX_POSTS_PER_ZONE
    w.tick_once(NOW + 10)
    assert sorted(r.text for r in store.list_feed(NOW + 10)) == ["A", "B"]


def test_identity_lookups_capped_per_zone(store, reader):
    reader.records[wall_index_name(PEER)] = [
        _post(ALICE, username=f"user{i}") for i in range(50)
    ]
    w = _worker(store, reader, [PEER])
    w.tick_once(NOW)
    lookups = [c for c in reader.calls if c != wall_index_name(PEER)]
    assert len(lookups) == MAX_IDENTITY_LOOKUPS_PER_ZONE == 20


def test_control_chars_in_remote_text_dropped(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [
        _post(ALICE, text="\x1b[31mred"),
        _post(ALICE, text="plain"),
    ]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert [r.text for r in store.list_feed(NOW)] == ["plain"]


def test_older_post_absent_from_index_stays(store, reader):
    _publish_identity(reader, ALICE)
    a = _post(ALICE, ts=NOW - 300, text="A")
    b = _post(ALICE, ts=NOW - 200, text="B")
    c = _post(ALICE, ts=NOW - 100, text="C")
    w = _worker(store, reader, [PEER])
    reader.records[wall_index_name(PEER)] = [a, b, c]
    w.tick_once(NOW)
    reader.records[wall_index_name(PEER)] = [b, c]
    w.tick_once(NOW + 10)
    assert sorted(r.text for r in store.list_feed(NOW + 10)) == ["A", "B", "C"]


def test_key_rotation_relooks_cached_identity(store, reader):
    _publish_identity(reader, ALICE)
    w = _worker(store, reader, [PEER])
    reader.records[wall_index_name(PEER)] = [_post(ALICE, text="old key")]
    w.tick_once(NOW)
    # alice rotates to a new key; the cached key no longer matches.
    _publish_identity(reader, ALICE2)
    reader.records[wall_index_name(PEER)] = [
        _post(ALICE, text="old key"),
        _post(ALICE2, text="new key"),
        _post(ALICE2, text="new key 2"),
    ]
    w.tick_once(NOW + 10)
    id_name = identity_domain("alice", PEER)
    assert reader.calls.count(id_name) == 2
    texts = sorted(r.text for r in store.list_feed(NOW + 10))
    assert "new key" in texts and "new key 2" in texts


def test_stop_during_long_zone_returns_promptly(store):
    class SlowReader(FakeReader):
        def query_txt_record(self, name):
            if name != wall_index_name(PEER):
                time.sleep(0.2)
            return super().query_txt_record(name)

    slow = SlowReader()
    slow.records[wall_index_name(PEER)] = [
        _post(ALICE, username=f"user{i}") for i in range(20)
    ]
    w = _worker(store, slow, [PEER], interval_seconds=3600)
    w.start()
    deadline = time.monotonic() + 5
    while len(slow.calls) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    t0 = time.monotonic()
    w.stop(timeout=5.0)
    assert time.monotonic() - t0 < 1.0
    assert w._thread is None
    assert len(slow.calls) < 10


def test_stop_timeout_keeps_thread_and_warns(store, caplog):
    release = threading.Event()

    class BlockingReader(FakeReader):
        def query_txt_record(self, name):
            release.wait(5)
            return super().query_txt_record(name)

    w = _worker(store, BlockingReader(), [PEER], interval_seconds=3600)
    w.start()
    time.sleep(0.05)
    with caplog.at_level(logging.WARNING, logger="dmp.server.wall_worker"):
        w.stop(timeout=0.05)
    assert w._thread is not None and w._thread.is_alive()
    assert any("did not stop" in r.getMessage() for r in caplog.records)
    release.set()
    w.stop(timeout=5.0)
    assert w._thread is None


def test_start_stop_runs_ticks(store, reader):
    w = _worker(store, reader, [PEER], interval_seconds=3600)
    w.start()
    try:
        deadline = time.monotonic() + 5
        while wall_index_name(PEER) not in reader.calls and time.monotonic() < deadline:
            time.sleep(0.02)
        assert wall_index_name(PEER) in reader.calls
    finally:
        w.stop()
    assert w._thread is None


def test_node_stop_stops_wall_worker(node):
    worker = node.wall_worker
    assert worker is not None
    thread = worker._thread
    assert thread is not None and thread.is_alive()
    node.stop()
    assert not thread.is_alive()


def test_uncached_author_with_several_posts_looked_up_once_per_tick(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [_post(ALICE), _post(ALICE)]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert reader.calls.count(identity_domain("alice", PEER)) == 1
    assert len(store.list_feed(NOW)) == 2


def _stored(store):
    return store._conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0]


@pytest.fixture
def blocked_store(tmp_path):
    bl = tmp_path / "block.txt"
    s = WallStore(
        str(tmp_path / "wall.db"),
        max_age_seconds=2592000,
        feed_size=50,
        blocklist_path=str(bl),
    )
    yield s, bl
    s.close()


def test_blocked_author_is_never_stored(blocked_store, reader):
    store, bl = blocked_store
    bl.write_text(f"author:alice@{PEER}\n")
    store.sweep(NOW)
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [_post(ALICE)]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert _stored(store) == 0


def test_blocked_zone_is_not_fetched(blocked_store, reader):
    store, bl = blocked_store
    bl.write_text(f"zone:{PEER}\n")
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [_post(ALICE)]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert reader.calls == []
    assert _stored(store) == 0


def test_expired_post_is_never_stored(reader, tmp_path):
    store = WallStore(str(tmp_path / "w.db"), max_age_seconds=1000, feed_size=50)
    try:
        _publish_identity(reader, ALICE)
        reader.records[wall_index_name(PEER)] = [
            _post(ALICE, ts=NOW - 1001, text="old"),
            _post(ALICE, ts=NOW - 10, text="new"),
        ]
        _worker(store, reader, [PEER]).tick_once(NOW)
        assert _stored(store) == 1
        assert [r.text for r in store.list_feed(NOW)] == ["new"]
    finally:
        store.close()


@pytest.mark.parametrize("username", ["al\u202eice", "al@ice", "Alice"])
def test_remote_username_must_be_a_registration_name(store, reader, username):
    _publish_identity(reader, ALICE, username=username)
    reader.records[wall_index_name(PEER)] = [_post(ALICE, username=username)]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert _stored(store) == 0


def test_remote_empty_username_dropped(store, reader):
    # The encoder refuses an empty name, so build the body by hand.
    import base64

    from dmp.core.wall import MAGIC

    spk = ALICE.get_signing_public_key_bytes()
    zone = PEER.encode()
    text = b"hi"
    body = (
        MAGIC
        + (999).to_bytes(16, "big")
        + (NOW - 60).to_bytes(8, "big")
        + b"\x00"
        + bytes([len(zone)])
        + zone
        + spk
        + len(text).to_bytes(2, "big")
        + text
    )
    wire = RECORD_PREFIX + base64.b64encode(body + ALICE.sign_data(body)).decode()
    assert WallPost.parse_and_verify(wire).username == ""
    reader.records[wall_index_name(PEER)] = [wire]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert _stored(store) == 0


def test_rotated_key_rejects_old_key_posts_after_cache_window(store, reader):
    _publish_identity(reader, ALICE)
    w = _worker(store, reader, [PEER])
    reader.records[wall_index_name(PEER)] = [_post(ALICE, text="before")]
    w.tick_once(NOW)
    _publish_identity(reader, ALICE2)
    # A peer serves a new post signed with alice's revoked key. The cached
    # key is older than one interval, so the current record is read.
    reader.records[wall_index_name(PEER)] = [_post(ALICE, text="forged")]
    w.tick_once(NOW + 400)
    assert sorted(r.text for r in store.list_feed(NOW + 400)) == ["before"]


@pytest.mark.parametrize("old_first", [True, False])
def test_rotation_check_is_independent_of_record_order(store, reader, old_first):
    _publish_identity(reader, ALICE)
    w = _worker(store, reader, [PEER])
    before = _post(ALICE, ts=NOW - 600, text="before")
    reader.records[wall_index_name(PEER)] = [before]
    w.tick_once(NOW)
    _publish_identity(reader, ALICE2)
    old = _post(ALICE, text="old key")
    new = _post(ALICE2, text="new key")
    reader.records[wall_index_name(PEER)] = [before] + (
        [old, new] if old_first else [new, old]
    )
    # Within the cache window, but one post does not match the cached key:
    # the author is looked up once and every post is checked against that.
    w.tick_once(NOW + 10)
    texts = sorted(r.text for r in store.list_feed(NOW + 10))
    assert texts == ["before", "new key"]
    assert reader.calls.count(identity_domain("alice", PEER)) == 2


def test_failed_lookup_after_rotation_accepts_nothing_keeps_stored(store, reader):
    _publish_identity(reader, ALICE)
    w = _worker(store, reader, [PEER])
    before = _post(ALICE, text="before")
    reader.records[wall_index_name(PEER)] = [before]
    w.tick_once(NOW)
    reader.fail.add(identity_domain("alice", PEER))
    reader.records[wall_index_name(PEER)] = [before, _post(ALICE, text="later")]
    w.tick_once(NOW + 400)
    assert [r.text for r in store.list_feed(NOW + 400)] == ["before"]


def test_cached_key_never_admits_a_new_post(store, reader):
    _publish_identity(reader, ALICE)
    w = _worker(store, reader, [PEER])
    before = _post(ALICE, ts=NOW - 600, text="before")
    reader.records[wall_index_name(PEER)] = [before]
    w.tick_once(NOW)
    _publish_identity(reader, ALICE2)
    # Early fetch, inside any cache window, with only old-key candidates.
    reader.records[wall_index_name(PEER)] = [before, _post(ALICE, text="revoked")]
    w.tick_once(NOW + 10)
    assert [r.text for r in store.list_feed(NOW + 10)] == ["before"]
    assert reader.calls.count(identity_domain("alice", PEER)) == 2


def test_author_with_only_stored_posts_is_not_looked_up(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [_post(ALICE), _post(ALICE)]
    w = _worker(store, reader, [PEER])
    w.tick_once(NOW)
    w.tick_once(NOW + 10)
    w.tick_once(NOW + 4000)
    assert reader.calls.count(identity_domain("alice", PEER)) == 1
    assert len(store.list_feed(NOW + 4000)) == 2


def _many_authors(reader, names):
    posts = []
    for name in names:
        _publish_identity(reader, ALICE, username=name)
        posts.append(_post(ALICE, username=name, text=name))
    return posts


def test_fifty_authors_all_federate_within_three_ticks(store, reader):
    names = [f"user{i:02d}" for i in range(50)]
    reader.records[wall_index_name(PEER)] = _many_authors(reader, names)
    w = _worker(store, reader, [PEER])
    for k in range(3):
        w.tick_once(NOW + 300 * k)
    assert sorted(r.text for r in store.list_feed(NOW + 600)) == names


def test_failing_authors_cannot_starve_the_lookup_budget(store, reader):
    bad = [f"a{i:02d}" for i in range(MAX_IDENTITY_LOOKUPS_PER_ZONE)]
    good = [f"b{i:02d}" for i in range(30)]
    posts = []
    for name in bad:
        reader.fail.add(identity_domain(name, PEER))
        posts.append(_post(ALICE, username=name, text=name))
    posts += _many_authors(reader, good)
    reader.records[wall_index_name(PEER)] = posts
    w = _worker(store, reader, [PEER])
    for k in range(3):
        w.tick_once(NOW + 300 * k)
    assert sorted(r.text for r in store.list_feed(NOW + 600)) == good


@pytest.mark.parametrize("alice_first", [True, False])
def test_tied_identity_records_with_different_keys_admit_nothing(
    store, reader, alice_first
):
    recs = [make_record(c, "alice", ts=NOW - 3600).sign(c) for c in (ALICE, ALICE2)]
    reader.records[identity_domain("alice", PEER)] = recs if alice_first else recs[::-1]
    reader.records[wall_index_name(PEER)] = [
        _post(ALICE, text="one"),
        _post(ALICE2, text="two"),
    ]
    _worker(store, reader, [PEER]).tick_once(NOW)
    assert store.list_feed(NOW) == []


def test_ambiguous_identity_keeps_stored_posts(store, reader):
    _publish_identity(reader, ALICE)
    a = _post(ALICE, text="a")
    reader.records[wall_index_name(PEER)] = [a]
    w = _worker(store, reader, [PEER])
    w.tick_once(NOW)
    reader.records[identity_domain("alice", PEER)] = [
        make_record(c, "alice", ts=NOW).sign(c) for c in (ALICE, ALICE2)
    ]
    reader.records[wall_index_name(PEER)] = [a, _post(ALICE, text="b")]
    w.tick_once(NOW + 300)
    assert [r.text for r in store.list_feed(NOW + 300)] == ["a"]


def test_block_added_during_lookups_is_applied_at_ingest(reader, tmp_path):
    bl = tmp_path / "block.txt"
    bl.write_text("")
    s = WallStore(
        str(tmp_path / "w.db"),
        max_age_seconds=2592000,
        feed_size=50,
        blocklist_path=str(bl),
    )
    try:
        _publish_identity(reader, ALICE)
        reader.records[wall_index_name(PEER)] = [_post(ALICE)]
        real = reader.query_txt_record

        def blocking_lookup(name):
            if name == identity_domain("alice", PEER):
                bl.write_text(f"zone:{PEER}\n")
                st = bl.stat()
                os.utime(bl, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))
            return real(name)

        reader.query_txt_record = blocking_lookup
        _worker(s, reader, [PEER]).tick_once(NOW)
        assert _stored(s) == 0
    finally:
        s.close()
