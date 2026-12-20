"""Federation worker: pulls peer zones' wall indexes into the local store.

Everything a peer serves is untrusted. These tests check that only posts
signed by the key in the author's own identity record, for an author of
the zone that served them, ever reach the store, and that one bad peer
cannot stop the worker.
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional

import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.identity import identity_domain, make_record
from dmp.core.wall import RECORD_PREFIX, WallPost, wall_index_name
from dmp.server.wall_store import WallStore
from dmp.server.wall_worker import WallWorker
from tests.test_node import node  # noqa: F401  (pytest fixture)

NOW = 1_750_000_000
OWN = "home.test"
PEER = "peer.test"
ALICE = DMPCrypto.from_private_bytes(bytes.fromhex("11" * 32))
MALLORY = DMPCrypto.from_private_bytes(bytes.fromhex("33" * 32))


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


def test_identity_lookup_cached(store, reader):
    _publish_identity(reader, ALICE)
    reader.records[wall_index_name(PEER)] = [_post(ALICE), _post(ALICE)]
    w = _worker(store, reader, [PEER], identity_cache_seconds=3600)
    w.tick_once(NOW)
    id_name = identity_domain("alice", PEER)
    assert reader.calls.count(id_name) == 1
    assert len(store.list_feed(NOW)) == 2
    # Still cached on the next tick; looked up again once it expires.
    w.tick_once(NOW + 100)
    assert reader.calls.count(id_name) == 1
    w.tick_once(NOW + 3601)
    assert reader.calls.count(id_name) == 2


def test_failed_identity_lookup_is_not_cached(store, reader):
    reader.records[wall_index_name(PEER)] = [_post(ALICE, text="early")]
    w = _worker(store, reader, [PEER])
    w.tick_once(NOW)
    assert store.list_feed(NOW) == []
    _publish_identity(reader, ALICE)
    w.tick_once(NOW + 10)
    assert [r.text for r in store.list_feed(NOW + 10)] == ["early"]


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
