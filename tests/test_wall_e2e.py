"""A post sent by DNS UPDATE to a running node shows up in its feed."""

from __future__ import annotations

import socket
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
import requests

from dmp.core.crypto import DMPCrypto
from dmp.core.identity import identity_domain
from dmp.core.wall import WallPost, wall_index_name, wall_rrset_name
from dmp.server.node import DMPNode, DMPNodeConfig

ZONE = "mesh.example.com"
ALICE = DMPCrypto.from_private_bytes(bytes.fromhex("11" * 32))


def _free_port(kind) -> int:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _both_free() -> int:
    for _ in range(50):
        port = _free_port(socket.SOCK_DGRAM)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no port free for both UDP and TCP")


@pytest.fixture
def node(tmp_path, monkeypatch):
    for var in (
        "DMP_SERVED_ZONE",
        "DMP_CLAIM_PROVIDER_ZONE",
        "DMP_CLUSTER_BASE_DOMAIN",
        "DMP_DOMAIN",
        "DMP_NODE_HOSTNAME",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("DMP_SERVED_ZONE", ZONE)
    cfg = DMPNodeConfig(
        db_path=str(tmp_path / "node.db"),
        dns_host="127.0.0.1",
        dns_port=_both_free(),
        http_host="127.0.0.1",
        http_port=_free_port(socket.SOCK_STREAM),
        cleanup_interval=0.1,
        dns_update_enabled=True,
    )
    n = DMPNode(cfg)
    n.start()
    try:
        yield n
    finally:
        n.stop()


def _txt(value: str):
    raw = value.encode("utf-8")
    strings = [raw[i : i + 255] for i in range(0, len(raw), 255)]
    return dns.rdtypes.ANY.TXT.TXT(dns.rdataclass.IN, dns.rdatatype.TXT, strings)


def _values(resp) -> list:
    return [
        b"".join(rd.strings).decode("utf-8") for rrset in resp.answer for rd in rrset
    ]


def test_post_reaches_feed_end_to_end(node):
    key = node.tsig_keystore.mint(
        name="alice",
        allowed_suffixes=(identity_domain("alice", ZONE),),
        subject=f"alice@{ZONE}",
        registered_spk=ALICE.get_signing_public_key_bytes().hex(),
    )
    wire = WallPost(
        post_id=bytes(range(16)),
        ts=int(time.time()) - 5,
        username="alice",
        zone=ZONE,
        ed25519_spk=ALICE.get_signing_public_key_bytes(),
        text="hello from alice",
    ).sign(ALICE)

    owner = wall_rrset_name("alice", ZONE)
    upd = dns.update.UpdateMessage(ZONE)
    upd.add(dns.name.from_text(owner + "."), 300, _txt(wire))
    kname = dns.name.from_text(key.name)
    upd.use_tsig({kname: dns.tsig.Key(kname, key.secret, key.algorithm)}, keyname=kname)
    resp = dns.query.tcp(upd, "127.0.0.1", port=node.dns.port, timeout=5.0)
    assert resp.rcode() == dns.rcode.NOERROR

    base = f"http://127.0.0.1:{node.http.port}"
    feed = requests.get(base + "/v1/wall", timeout=5).json()
    assert feed["zone"] == ZONE
    assert [p["text"] for p in feed["posts"]] == ["hello from alice"]
    assert feed["posts"][0]["author"] == f"alice@{ZONE}"
    assert feed["posts"][0]["wire"] == wire

    q = dns.message.make_query(wall_index_name(ZONE), "TXT")
    answer = dns.query.tcp(q, "127.0.0.1", port=node.dns.port, timeout=5.0)
    assert _values(answer) == [wire]

    page = requests.get(base + "/wall", timeout=5).text
    assert "hello from alice" in page
    pol = requests.get(base + "/v1/wall/policy?user=alice", timeout=5).json()
    assert pol["allowed"] is True and pol["remaining"] == pol["daily_limit"] - 1
