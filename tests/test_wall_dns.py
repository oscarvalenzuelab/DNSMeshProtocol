"""Wall posts written by DNS UPDATE and served back by TXT query."""

from __future__ import annotations

import threading
import time

import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.TXT
import dns.tsig
import dns.update
import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.identity import identity_domain
from dmp.core.wall import WallPost, wall_index_name, wall_rrset_name
from dmp.server import dns_server
from dmp.server.dns_server import DMPDnsServer
from dmp.server.wall_policy import WallPolicy
from dmp.server.wall_store import WallStore
from tests.test_dns_server import _send_update
from tests.test_dns_update_writer import (  # noqa: F401  (pytest fixtures)
    _free_udp_port,
    keystore,
    record_store,
)

ZONE = "example.com"
ALICE = DMPCrypto.from_private_bytes(bytes.fromhex("11" * 32))
BOB = DMPCrypto.from_private_bytes(bytes.fromhex("22" * 32))


@pytest.fixture
def wall_store(tmp_path):
    s = WallStore(str(tmp_path / "wall.db"), max_age_seconds=2592000, feed_size=50)
    yield s
    s.close()


def _start(record_store, keystore, **kwargs):
    if kwargs.get("wall_store") is not None:
        kwargs.setdefault("wall_policy", WallPolicy())
    kwargs.setdefault("allowed_zones", (ZONE,))
    server = DMPDnsServer(
        record_store,
        host="127.0.0.1",
        port=_free_udp_port(),
        writer=record_store,
        tsig_keystore=keystore,
        **{"tcp_enabled": False, **kwargs},
    )
    server.start()
    return server


def _key(keystore, username, crypto, *, subject=None, spk=None, zone=ZONE, name=None):
    return keystore.mint(
        name=name or username,
        allowed_suffixes=(identity_domain(username, zone),),
        subject=f"{username}@{zone}" if subject is None else subject,
        registered_spk=(
            crypto.get_signing_public_key_bytes().hex() if spk is None else spk
        ),
    )


_n = [0]


def _wire(crypto, username="alice", *, ts=None, text="hello wall", zone=ZONE):
    _n[0] += 1
    return WallPost(
        post_id=_n[0].to_bytes(16, "big"),
        ts=int(time.time()) - 5 if ts is None else ts,
        username=username,
        zone=zone,
        ed25519_spk=crypto.get_signing_public_key_bytes(),
        text=text,
    ).sign(crypto)


def _txt(value):
    raw = value.encode("utf-8")
    strings = [raw[i : i + 255] for i in range(0, len(raw), 255)]
    return dns.rdtypes.ANY.TXT.TXT(dns.rdataclass.IN, dns.rdatatype.TXT, strings)


def _abs(owner):
    return dns.name.from_text(owner.rstrip(".") + ".")


def _update(key, *, adds=(), delete_values=(), delete_names=(), zone=ZONE):
    upd = dns.update.UpdateMessage(zone)
    for owner, value in adds:
        upd.add(_abs(owner), 300, _txt(value))
    for owner, value in delete_values:
        upd.delete(_abs(owner), _txt(value))
    for owner in delete_names:
        upd.delete(_abs(owner), "TXT")
    if key is not None:
        kname = dns.name.from_text(key.name)
        upd.use_tsig(
            {kname: dns.tsig.Key(kname, key.secret, key.algorithm)}, keyname=kname
        )
    return upd


def _send(server, upd):
    return _send_update(upd, server.port).rcode()


def _query(server, owner):
    q = dns.message.make_query(owner, "TXT")
    return dns.query.udp(q, "127.0.0.1", port=server.port, timeout=2.0)


def _values(resp):
    out = []
    for rrset in resp.answer:
        for rd in rrset:
            out.append(b"".join(rd.strings).decode("utf-8"))
    return out


ALICE_WALL = wall_rrset_name("alice", ZONE)


def test_is_wall_owner():
    is_wall_owner = dns_server.is_wall_owner
    assert is_wall_owner(ALICE_WALL, ZONE)
    assert is_wall_owner(ALICE_WALL.upper() + ".", ZONE)
    assert not is_wall_owner(identity_domain("alice", ZONE), ZONE)
    assert not is_wall_owner("x." + ALICE_WALL, ZONE)
    assert not is_wall_owner(ALICE_WALL, "other.com")
    assert not is_wall_owner("wall.id-zzzz.example.com", ZONE)


def test_local_author_for_owner(wall_store):
    now = int(time.time())
    wire = _wire(ALICE)
    wall_store.add_local(WallPost.parse_and_verify(wire), wire, now)
    assert wall_store.local_author_for_owner(ALICE_WALL, ZONE) == "alice"
    assert wall_store.local_author_for_owner(ALICE_WALL.upper() + ".", ZONE) == "alice"
    assert wall_store.local_author_for_owner(wall_rrset_name("bob", ZONE), ZONE) is None


def test_post_accepted_and_served_with_300_ttl(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        assert _send(server, _update(key, adds=[(ALICE_WALL, wire)])) == (
            dns.rcode.NOERROR
        )
        resp = _query(server, ALICE_WALL)
        idx = _query(server, wall_index_name(ZONE))
    finally:
        server.stop()
    assert resp.rcode() == dns.rcode.NOERROR
    assert _values(resp) == [wire]
    assert resp.answer[0].ttl == 300
    assert _values(idx) == [wire]
    assert idx.answer[0].ttl == 300


def test_post_with_other_users_key_refused(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    forged = _wire(BOB, username="alice")
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, forged)]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_bobs_post_under_alices_key_refused(record_store, keystore, wall_store):
    """A wire naming bob, even when signed with alice's own key, is refused."""
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE, username="bob")
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc_own = _send(server, _update(key, adds=[(ALICE_WALL, wire)]))
        rc_bob = _send(
            server, _update(key, adds=[(wall_rrset_name("bob", ZONE), wire)])
        )
    finally:
        server.stop()
    assert rc_own == dns.rcode.REFUSED
    assert rc_bob == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_other_zone_refused(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE, zone="other.com")
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, wire)]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED


def test_key_without_subject_or_spk_refused(record_store, keystore, wall_store):
    no_subject = _key(keystore, "alice", ALICE, subject="")
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc1 = _send(server, _update(no_subject, adds=[(ALICE_WALL, _wire(ALICE))]))
        no_spk = _key(keystore, "alice", ALICE, spk="")
        rc2 = _send(server, _update(no_spk, adds=[(ALICE_WALL, _wire(ALICE))]))
    finally:
        server.stop()
    assert rc1 == dns.rcode.REFUSED
    assert rc2 == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_unsigned_wall_update_refused(record_store, keystore, wall_store):
    server = _start(
        record_store, keystore, wall_store=wall_store, claim_publish_enabled=True
    )
    try:
        rc = _send(server, _update(None, adds=[(ALICE_WALL, _wire(ALICE))]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_future_post_refused_beyond_skew(
    record_store, keystore, wall_store, monkeypatch
):
    now = int(time.time())

    class _FrozenTime:
        @staticmethod
        def time():
            return float(now)

    # Freeze the server's clock so the 299/301 boundary cannot drift.
    monkeypatch.setattr(dns_server, "time", _FrozenTime)
    key = _key(keystore, "alice", ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        ok = _send(
            server, _update(key, adds=[(ALICE_WALL, _wire(ALICE, ts=now + 299))])
        )
        edge = _send(
            server, _update(key, adds=[(ALICE_WALL, _wire(ALICE, ts=now + 300))])
        )
        late = _send(
            server, _update(key, adds=[(ALICE_WALL, _wire(ALICE, ts=now + 301))])
        )
    finally:
        server.stop()
    assert ok == dns.rcode.NOERROR
    assert edge == dns.rcode.NOERROR
    assert late == dns.rcode.REFUSED


def test_too_old_post_refused(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(max_age_seconds=3600),
    )
    try:
        old = _wire(ALICE, ts=int(time.time()) - 3700)
        rc = _send(server, _update(key, adds=[(ALICE_WALL, old)]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED


def test_policy_nobody_refuses(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(posting="nobody"),
    )
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, _wire(ALICE))]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_policy_list_refuses_unlisted(record_store, keystore, wall_store):
    alice = _key(keystore, "alice", ALICE)
    bob = _key(keystore, "bob", BOB)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(posting="list", posters=frozenset({"bob"})),
    )
    try:
        rc_alice = _send(server, _update(alice, adds=[(ALICE_WALL, _wire(ALICE))]))
        rc_bob = _send(
            server,
            _update(
                bob,
                adds=[(wall_rrset_name("bob", ZONE), _wire(BOB, username="bob"))],
            ),
        )
    finally:
        server.stop()
    assert rc_alice == dns.rcode.REFUSED
    assert rc_bob == dns.rcode.NOERROR


def test_daily_limit(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(daily_limit=2),
    )
    try:
        rcs = [
            _send(server, _update(key, adds=[(ALICE_WALL, _wire(ALICE))]))
            for _ in range(3)
        ]
    finally:
        server.stop()
    assert rcs == [dns.rcode.NOERROR, dns.rcode.NOERROR, dns.rcode.REFUSED]


def test_daily_limit_counts_adds_in_one_packet(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(daily_limit=2),
    )
    try:
        adds = [(ALICE_WALL, _wire(ALICE)) for _ in range(3)]
        rc = _send(server, _update(key, adds=adds))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_too_long_refused(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        long_rc = _send(
            server, _update(key, adds=[(ALICE_WALL, _wire(ALICE, text="😀" * 281))])
        )
        ok_rc = _send(
            server, _update(key, adds=[(ALICE_WALL, _wire(ALICE, text="😀" * 280))])
        )
    finally:
        server.stop()
    assert long_rc == dns.rcode.REFUSED
    assert ok_rc == dns.rcode.NOERROR


def test_delete_one_value_removes_post(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        assert _send(server, _update(key, adds=[(ALICE_WALL, wire)])) == (
            dns.rcode.NOERROR
        )
        rc = _send(server, _update(key, delete_values=[(ALICE_WALL, wire)]))
        resp = _query(server, ALICE_WALL)
    finally:
        server.stop()
    assert rc == dns.rcode.NOERROR
    assert wall_store.list_feed(int(time.time())) == []
    assert resp.rcode() == dns.rcode.NXDOMAIN


def test_delete_of_other_users_post_does_nothing(record_store, keystore, wall_store):
    alice = _key(keystore, "alice", ALICE)
    bob = _key(keystore, "bob", BOB)
    wire = _wire(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        _send(server, _update(alice, adds=[(ALICE_WALL, wire)]))
        rc_own = _send(
            server,
            _update(bob, delete_values=[(wall_rrset_name("bob", ZONE), wire)]),
        )
        rc_alices = _send(server, _update(bob, delete_values=[(ALICE_WALL, wire)]))
    finally:
        server.stop()
    assert rc_alices == dns.rcode.REFUSED
    # A delete at bob's own wall name is allowed and matches nothing.
    assert rc_own == dns.rcode.NOERROR
    assert len(wall_store.list_feed(int(time.time()))) == 1


def test_delete_whole_wall_name_refused(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        _send(server, _update(key, adds=[(ALICE_WALL, wire)]))
        rc = _send(server, _update(key, delete_names=[ALICE_WALL]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert len(wall_store.list_feed(int(time.time()))) == 1


def test_mixed_packet_refused(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    ident = identity_domain("alice", ZONE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc = _send(
            server,
            _update(key, adds=[(ALICE_WALL, _wire(ALICE)), (ident, "v=dmp1;t=x")]),
        )
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []
    assert not record_store.query_txt_record(ident)


def test_one_bad_post_refuses_the_packet(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        good = _wire(ALICE)
        bad = _wire(BOB, username="alice")
        rc = _send(server, _update(key, adds=[(ALICE_WALL, good), (ALICE_WALL, bad)]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_wall_names_bypass_general_store(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, _wire(ALICE))]))
        # A case-variant owner is still a wall name, not a general record.
        rc_upper = _send(
            server, _update(key, adds=[(ALICE_WALL.upper(), _wire(ALICE))])
        )
    finally:
        server.stop()
    assert rc == dns.rcode.NOERROR
    assert rc_upper == dns.rcode.NOERROR
    assert not record_store.query_txt_record(ALICE_WALL)
    assert len(wall_store.list_feed(int(time.time()))) == 2


def test_wall_query_never_falls_through(record_store, keystore, wall_store):
    record_store.publish_txt_record(ALICE_WALL, "general", ttl=60)
    record_store.publish_txt_record(wall_index_name(ZONE), "general", ttl=60)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        resp = _query(server, ALICE_WALL)
        idx = _query(server, wall_index_name(ZONE))
    finally:
        server.stop()
    assert resp.rcode() == dns.rcode.NXDOMAIN
    assert idx.rcode() == dns.rcode.NXDOMAIN


def test_without_wall_store_behaviour_unchanged(record_store, keystore):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    server = _start(record_store, keystore)
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, wire)]))
        resp = _query(server, ALICE_WALL)
    finally:
        server.stop()
    assert rc == dns.rcode.NOERROR
    assert record_store.query_txt_record(ALICE_WALL) == [wire]
    assert _values(resp) == [wire]
    assert resp.answer[0].ttl == server.ttl


def test_post_and_query_over_tcp(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store, tcp_enabled=True)
    try:
        upd = _update(key, adds=[(ALICE_WALL, wire)])
        rc = dns.query.tcp(upd, "127.0.0.1", port=server.port, timeout=2.0).rcode()
        q = dns.message.make_query(ALICE_WALL, "TXT")
        resp = dns.query.tcp(q, "127.0.0.1", port=server.port, timeout=2.0)
    finally:
        server.stop()
    assert rc == dns.rcode.NOERROR
    assert _values(resp) == [wire]
    assert resp.answer[0].ttl == 300


def test_wall_store_without_policy_is_refused(record_store, wall_store):
    with pytest.raises(ValueError):
        DMPDnsServer(record_store, port=0, wall_store=wall_store)


def test_two_zones_never_mix(record_store, keystore, wall_store):
    other = "other.test"
    key_a = _key(keystore, "alice", ALICE)
    key_b = _key(keystore, "alice", ALICE, zone=other, name="alice-other")
    wire_a = _wire(ALICE)
    wire_b = _wire(ALICE, zone=other)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(daily_limit=1),
        allowed_zones=(ZONE, other),
    )
    try:
        rc_a = _send(server, _update(key_a, adds=[(ALICE_WALL, wire_a)]))
        rc_b = _send(
            server,
            _update(
                key_b, adds=[(wall_rrset_name("alice", other), wire_b)], zone=other
            ),
        )
        idx_a = _query(server, wall_index_name(ZONE))
        own_a = _query(server, ALICE_WALL)
        idx_b = _query(server, wall_index_name(other))
    finally:
        server.stop()
    # The daily limit of 1 is per (user, zone): both posts land.
    assert rc_a == dns.rcode.NOERROR
    assert rc_b == dns.rcode.NOERROR
    assert _values(idx_a) == [wire_a]
    assert _values(own_a) == [wire_a]
    assert _values(idx_b) == [wire_b]


def test_concurrent_packets_respect_daily_limit(record_store, keystore, wall_store):
    key = _key(keystore, "alice", ALICE)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        wall_policy=WallPolicy(daily_limit=20, feed_size=100),
    )
    wires = [[_wire(ALICE) for _ in range(5)] for _ in range(8)]
    barrier = threading.Barrier(8)

    def worker(batch):
        barrier.wait()
        for w in batch:
            _send(server, _update(key, adds=[(ALICE_WALL, w)]))

    try:
        threads = [threading.Thread(target=worker, args=(b,)) for b in wires]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        server.stop()
    assert len(wall_store.list_feed(int(time.time()))) == 20


def test_non_wall_answer_keeps_server_ttl(record_store, keystore, wall_store):
    record_store.publish_txt_record("foo.example.com", "v=dmp1;t=x", ttl=60)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        resp = _query(server, "foo.example.com")
    finally:
        server.stop()
    assert _values(resp) == ["v=dmp1;t=x"]
    assert resp.answer[0].ttl == server.ttl
    assert server.ttl != 300


def test_blocked_local_post_not_served(record_store, keystore, tmp_path):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    post = WallPost.parse_and_verify(wire)
    bl = tmp_path / "block.txt"
    bl.write_text(post.post_id_hex + "\n")
    store = WallStore(
        str(tmp_path / "blocked.db"),
        max_age_seconds=2592000,
        feed_size=50,
        blocklist_path=str(bl),
    )
    server = _start(record_store, keystore, wall_store=store)
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, wire)]))
        own = _query(server, ALICE_WALL)
        idx = _query(server, wall_index_name(ZONE))
    finally:
        server.stop()
        store.close()
    assert rc == dns.rcode.NOERROR
    assert own.rcode() == dns.rcode.NXDOMAIN
    assert idx.rcode() == dns.rcode.NXDOMAIN


def test_subject_host_below_zone_can_post(record_store, keystore, wall_store):
    """Registration lets the subject host be the node's HTTP hostname under
    the served zone; such a user still posts to the zone's wall."""
    key = _key(keystore, "alice", ALICE, subject="alice@api.example.com")
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc = _send(server, _update(key, adds=[(ALICE_WALL, _wire(ALICE))]))
    finally:
        server.stop()
    assert rc == dns.rcode.NOERROR
    assert len(wall_store.list_feed(int(time.time()))) == 1


def test_key_scope_binds_wall_writes_even_with_open_authorizer(
    record_store, keystore, wall_store
):
    """The key's own scope is checked for wall ops, independent of the
    authorizer callable, so a permissive authorizer cannot open cross-zone
    wall writes."""
    key = keystore.mint(
        name="alice",
        allowed_suffixes=(identity_domain("alice", "other.zone"),),
        subject=f"alice@{ZONE}",
        registered_spk=ALICE.get_signing_public_key_bytes().hex(),
    )
    wire = _wire(ALICE)
    server = _start(
        record_store,
        keystore,
        wall_store=wall_store,
        update_authorizer=lambda _key_name, _op, _owner: True,
    )
    try:
        rc_add = _send(server, _update(key, adds=[(ALICE_WALL, wire)]))
        rc_del = _send(server, _update(key, delete_values=[(ALICE_WALL, wire)]))
    finally:
        server.stop()
    assert rc_add == dns.rcode.REFUSED
    assert rc_del == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


def test_post_with_bidi_username_refused(record_store, keystore, wall_store):
    name = "al\u202eice"
    key = _key(keystore, name, ALICE, name="bidi")
    wire = _wire(ALICE, username=name)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        rc = _send(server, _update(key, adds=[(wall_rrset_name(name, ZONE), wire)]))
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert wall_store.list_feed(int(time.time())) == []


@pytest.mark.parametrize("delete_first", [True, False])
def test_delete_and_add_of_same_post_refused(
    record_store, keystore, wall_store, delete_first
):
    key = _key(keystore, "alice", ALICE)
    wire = _wire(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        assert _send(server, _update(key, adds=[(ALICE_WALL, wire)])) == (
            dns.rcode.NOERROR
        )
        upd = dns.update.UpdateMessage(ZONE)
        if delete_first:
            upd.delete(_abs(ALICE_WALL), _txt(wire))
            upd.add(_abs(ALICE_WALL), 300, _txt(wire))
        else:
            upd.add(_abs(ALICE_WALL), 300, _txt(wire))
            upd.delete(_abs(ALICE_WALL), _txt(wire))
        kname = dns.name.from_text(key.name)
        upd.use_tsig(
            {kname: dns.tsig.Key(kname, key.secret, key.algorithm)}, keyname=kname
        )
        rc = _send(server, upd)
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert [r.wire for r in wall_store.list_feed(int(time.time()))] == [wire]


def test_delete_and_add_of_same_post_id_with_new_text_refused(
    record_store, keystore, wall_store
):
    key = _key(keystore, "alice", ALICE)
    old = _wire(ALICE, text="first")
    pid = WallPost.parse_and_verify(old).post_id
    edited = WallPost(
        post_id=pid,
        ts=int(time.time()) - 5,
        username="alice",
        zone=ZONE,
        ed25519_spk=ALICE.get_signing_public_key_bytes(),
        text="edited",
    ).sign(ALICE)
    server = _start(record_store, keystore, wall_store=wall_store)
    try:
        assert _send(server, _update(key, adds=[(ALICE_WALL, old)])) == (
            dns.rcode.NOERROR
        )
        rc = _send(
            server,
            _update(
                key, adds=[(ALICE_WALL, edited)], delete_values=[(ALICE_WALL, old)]
            ),
        )
    finally:
        server.stop()
    assert rc == dns.rcode.REFUSED
    assert [r.wire for r in wall_store.list_feed(int(time.time()))] == [old]
