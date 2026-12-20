"""aggregate() in examples/directory_aggregator.py, fed from a fake DNS.

A ``_dnsmesh-seen`` wire is a peer's own signed heartbeat republished by
the seed. The republisher cannot refresh its ``ts``, so a seen wire is
routinely older than the 300s replay window that guards a live self-row.
These tests pin that the federation edges survive that age while the
self-row window and ``exp`` still hold.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Dict, List

import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.heartbeat import HeartbeatRecord
from dmp.server.heartbeat_worker import heartbeat_rrset_name, seen_rrset_name

_PATH = Path(__file__).resolve().parent.parent / "examples" / "directory_aggregator.py"
_spec = importlib.util.spec_from_file_location("directory_aggregator", _PATH)
da = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("directory_aggregator", da)
_spec.loader.exec_module(da)

NOW = 1_800_000_000
ZONES = ["a.mesh.test", "b.mesh.test", "c.mesh.test"]


def _crypto(zone: str) -> DMPCrypto:
    return DMPCrypto.from_passphrase(f"op-{zone}", salt=zone.encode().ljust(32, b"x"))


def _wire(zone: str, *, age: int, ttl: int = 86_400) -> str:
    c = _crypto(zone)
    ts = NOW - age
    return HeartbeatRecord(
        endpoint=f"https://{zone}",
        operator_spk=c.get_signing_public_key_bytes(),
        version="0.1.0",
        ts=ts,
        exp=ts + ttl,
    ).sign(c)


def _spk(zone: str) -> str:
    return _crypto(zone).get_signing_public_key_bytes().hex()


@pytest.fixture
def dns(monkeypatch) -> Dict[str, List[str]]:
    records: Dict[str, List[str]] = {}

    class FakePool:
        def __init__(self, *_a, **_k) -> None:
            pass

        def query_txt_record(self, name: str):
            return list(records.get(name, []))

    monkeypatch.setattr(da, "ResolverPool", FakePool)
    monkeypatch.setattr(da, "_lookup_geo", lambda *_a, **_k: None)
    monkeypatch.setattr(da, "_RESOLVERS", [])
    return records


def _mesh(dns: Dict[str, List[str]], *, self_age: int, seen_age: int) -> None:
    """Every zone publishes its own heartbeat and republishes the
    other two zones' heartbeats as seen wires."""
    for z in ZONES:
        dns[heartbeat_rrset_name(z)] = [_wire(z, age=self_age)]
        dns[seen_rrset_name(z)] = [_wire(p, age=seen_age) for p in ZONES if p != z]


def _edges(result) -> set:
    return {(e["from_spk"], e["to_spk"]) for e in result.seen_edges}


ALL_EDGES = {(_spk(a), _spk(b)) for a in ZONES for b in ZONES if a != b}


@pytest.mark.parametrize("seen_age", [301, 383, 3509])
def test_republished_seen_wire_older_than_replay_window_keeps_its_edge(
    dns, seen_age
) -> None:
    _mesh(dns, self_age=60, seen_age=seen_age)
    result = da.aggregate(ZONES, now=NOW)
    assert len(result.seen_edges) == 6
    assert _edges(result) == ALL_EDGES
    for e in result.seen_edges:
        assert e["last_seen_ts"] == NOW - seen_age


def test_fresh_seen_wires_give_full_mesh(dns) -> None:
    _mesh(dns, self_age=60, seen_age=60)
    assert _edges(da.aggregate(ZONES, now=NOW)) == ALL_EDGES


def test_expired_seen_wire_gives_no_edge(dns) -> None:
    _mesh(dns, self_age=60, seen_age=60)
    dns[seen_rrset_name("a.mesh.test")] = [
        _wire("b.mesh.test", age=1000, ttl=900),  # exp passed 100s ago
        _wire("c.mesh.test", age=400),
    ]
    edges = _edges(da.aggregate(ZONES, now=NOW))
    assert (_spk("a.mesh.test"), _spk("b.mesh.test")) not in edges
    assert (_spk("a.mesh.test"), _spk("c.mesh.test")) in edges


@pytest.mark.parametrize("self_age", [301, 899])
def test_self_heartbeat_inside_three_refresh_intervals_is_live(dns, self_age) -> None:
    _mesh(dns, self_age=60, seen_age=400)
    dns[heartbeat_rrset_name("a.mesh.test")] = [_wire("a.mesh.test", age=self_age)]
    result = da.aggregate(ZONES, now=NOW)
    assert _spk("a.mesh.test") in {n.operator_spk_hex for n in result.nodes}
    assert _edges(result) == ALL_EDGES


def test_self_heartbeat_older_than_three_refresh_intervals_is_rejected(dns) -> None:
    _mesh(dns, self_age=60, seen_age=400)
    # a stopped 901s ago: its own row and every republished copy of it
    # carry that last ts.
    dns[heartbeat_rrset_name("a.mesh.test")] = [_wire("a.mesh.test", age=901)]
    for z, other in (("b.mesh.test", "c.mesh.test"), ("c.mesh.test", "b.mesh.test")):
        dns[seen_rrset_name(z)] = [
            _wire("a.mesh.test", age=901),
            _wire(other, age=400),
        ]
    result = da.aggregate(ZONES, now=NOW)
    a = _spk("a.mesh.test")
    # a's stale self-row neither lists a nor lets a originate edges,
    # and edges into a are dropped because a is not listed.
    assert a not in {n.operator_spk_hex for n in result.nodes}
    assert not any(a in e for e in _edges(result))
    assert _edges(result) == {
        (_spk("b.mesh.test"), _spk("c.mesh.test")),
        (_spk("c.mesh.test"), _spk("b.mesh.test")),
    }


def test_stale_seen_wire_does_not_list_a_node_on_its_own(dns) -> None:
    # d publishes no zone of its own; only a republishes it, 400s old.
    d = "d.mesh.test"
    _mesh(dns, self_age=60, seen_age=60)
    dns[seen_rrset_name("a.mesh.test")].append(_wire(d, age=1000))
    result = da.aggregate(ZONES, now=NOW)
    assert _spk(d) not in {n.operator_spk_hex for n in result.nodes}
    # An edge to a key that is not in the node list is not published:
    # a hostile seed could otherwise mint edges to arbitrary keys.
    assert (_spk("a.mesh.test"), _spk(d)) not in _edges(result)


def test_fresh_seen_wire_still_lists_a_peer_without_its_own_zone(dns) -> None:
    d = "d.mesh.test"
    _mesh(dns, self_age=60, seen_age=60)
    dns[seen_rrset_name("a.mesh.test")].append(_wire(d, age=100))
    result = da.aggregate(ZONES, now=NOW)
    assert _spk(d) in {n.operator_spk_hex for n in result.nodes}


def test_edge_to_unlisted_key_is_dropped_even_when_fresh_elsewhere(dns) -> None:
    # A seen wire whose signer never has a live wire anywhere is not a node.
    _mesh(dns, self_age=60, seen_age=60)
    dns[seen_rrset_name("a.mesh.test")].append(_wire("x.mesh.test", age=2000))
    result = da.aggregate(ZONES, now=NOW)
    listed = {n.operator_spk_hex for n in result.nodes}
    for e in result.seen_edges:
        assert e["from_spk"] in listed and e["to_spk"] in listed
    assert len(result.seen_edges) == 6


def test_future_dated_seen_wire_cannot_pin_last_seen_ts(dns) -> None:
    _mesh(dns, self_age=60, seen_age=60)
    dns[seen_rrset_name("a.mesh.test")].append(_wire("b.mesh.test", age=-301))
    result = da.aggregate(ZONES, now=NOW)
    for e in result.seen_edges:
        assert e["last_seen_ts"] <= NOW
    assert len(result.seen_edges) == 6


def test_future_dated_self_heartbeat_is_rejected(dns) -> None:
    _mesh(dns, self_age=60, seen_age=60)
    dns[heartbeat_rrset_name("a.mesh.test")] = [_wire("a.mesh.test", age=-301)]
    result = da.aggregate(ZONES, now=NOW)
    a = _spk("a.mesh.test")
    # a is still listed through b's and c's seen wires, but its own
    # future-dated self-row is refused, so a originates no edges.
    assert not any(f == a for f, _ in _edges(result))
    for n in result.nodes:
        assert n.ts <= NOW + 300


def test_slightly_future_self_heartbeat_is_accepted(dns) -> None:
    # Clock skew up to 300s is tolerated, as before.
    _mesh(dns, self_age=60, seen_age=60)
    dns[heartbeat_rrset_name("a.mesh.test")] = [_wire("a.mesh.test", age=-200)]
    assert _edges(da.aggregate(ZONES, now=NOW)) == ALL_EDGES


@pytest.mark.parametrize(
    "interval,self_age,live",
    [(100, 250, True), (100, 301, False), (600, 1700, True), (600, 1801, False)],
)
def test_live_window_follows_the_configured_interval(
    dns, interval, self_age, live
) -> None:
    _mesh(dns, self_age=60, seen_age=60)
    dns[heartbeat_rrset_name("a.mesh.test")] = [_wire("a.mesh.test", age=self_age)]
    for z, other in (("b.mesh.test", "c.mesh.test"), ("c.mesh.test", "b.mesh.test")):
        dns[seen_rrset_name(z)] = [
            _wire("a.mesh.test", age=self_age),
            _wire(other, age=60),
        ]
    result = da.aggregate(ZONES, now=NOW, heartbeat_interval_seconds=interval)
    listed = {n.operator_spk_hex for n in result.nodes}
    assert (_spk("a.mesh.test") in listed) is live


def test_cli_passes_heartbeat_interval(monkeypatch, tmp_path) -> None:
    seen = {}

    def fake_aggregate(seeds, *, now=None, heartbeat_interval_seconds=300):
        seen["interval"] = heartbeat_interval_seconds
        return da.AggregateResult(nodes=[])

    monkeypatch.setattr(da, "aggregate", fake_aggregate)
    monkeypatch.setattr(da, "emit_json", lambda *a, **k: None)
    monkeypatch.setattr(da, "emit_html", lambda *a, **k: None)
    da.main(
        [
            "--seed",
            "a.mesh.test",
            "--out-dir",
            str(tmp_path),
            "--heartbeat-interval",
            "120",
        ]
    )
    assert seen["interval"] == 120
