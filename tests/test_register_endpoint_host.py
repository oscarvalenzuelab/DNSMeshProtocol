"""A token registered at one of a node's addresses works at the other (#263).

All live nodes serve their HTTP API on two hostnames. These tests run the
real commands against a real node reached as ``dmp.example.com`` (the address
given to ``register``) and ``example.com`` (the address in the config).
"""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from dmp import cli
from dmp.client import node_tokens as nt
from dmp.core.crypto import DMPCrypto
from dmp.core.heartbeat import HeartbeatRecord
from dmp.network.memory import InMemoryDNSStore
from dmp.server.http_api import DMPHttpApi
from dmp.server.registration import RegistrationConfig
from dmp.server.tokens import TokenStore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def start_node(tmp_path: Path):
    running = []

    def start(name: str):
        store = InMemoryDNSStore()
        tokens = TokenStore(str(tmp_path / f"node-{len(running)}.db"))
        api = DMPHttpApi(
            store,
            host="127.0.0.1",
            port=_free_port(),
            bearer_token="op-token",
            auth_mode="multi-tenant",
            token_store=tokens,
            registration_config=RegistrationConfig(
                enabled=True,
                node_hostname=name,
                endpoint_rate_per_sec=100.0,
                endpoint_rate_burst=100.0,
            ),
        )
        api.start()
        running.append((api, tokens))
        return api, store

    yield start
    for api, tokens in running:
        api.stop()
        tokens.close()


@pytest.fixture
def home(tmp_path: Path, monkeypatch):
    path = tmp_path / "config"
    monkeypatch.setenv("DMP_CONFIG_HOME", str(path))
    monkeypatch.setenv("DMP_PASSPHRASE", "alice-pp")
    # main() writes this one straight into os.environ; setenv first so
    # monkeypatch puts back whatever was there.
    monkeypatch.setenv("DMP_TOKENS_HOME", "")
    # No test may find, or write, the token files of whoever runs it.
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    return path


@pytest.fixture(autouse=True)
def local_names(monkeypatch):
    """example.com and every name under it is this machine."""
    real = socket.getaddrinfo

    def lookup(host, *args, **kwargs):
        if isinstance(host, str) and (f".{host}").endswith(".example.com"):
            host = "127.0.0.1"
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", lookup)


@pytest.fixture(autouse=True)
def zone(monkeypatch):
    """The DNS of the user's zone. Tests publish into it."""
    store = InMemoryDNSStore()
    monkeypatch.setattr(cli, "_make_reader", lambda config: store)
    return store


def _announce(zone, endpoint: str, *, at: str = "dmp.example.com", age: int = 0):
    """Publish the signed record that names the zone's own API address."""
    crypto = DMPCrypto.from_passphrase("operator", salt=b"0" * 32)
    ts = int(time.time()) - age
    wire = HeartbeatRecord(
        endpoint=endpoint,
        operator_spk=crypto.get_signing_public_key_bytes(),
        version="0.9.5",
        ts=ts,
        exp=ts + 86400,
        claim_provider_zone=at,
    ).sign(crypto)
    assert zone.publish_txt_record(f"_dnsmesh-heartbeat.{at}", wire)


def _init(endpoint: str) -> None:
    rc = cli.main(
        [
            "init",
            "alice",
            "--domain",
            "dmp.example.com",
            "--endpoint",
            endpoint,
            "--no-default-resolvers",
            "--no-probe-local-dns",
        ]
    )
    assert rc == 0


def _register(node: str) -> None:
    assert cli.main(["register", "--scheme", "http", "--node", node]) == 0


def _publish() -> int:
    try:
        return cli.main(["identity", "publish"])
    except SystemExit as exc:
        return int(exc.code or 0)


def _names(store: InMemoryDNSStore) -> list:
    return [n for n in store.list_names() if n.startswith("id-")]


# Nodes publish the record every few minutes, and resolvers cache it.
@pytest.mark.parametrize("age", [0, 3600])
def test_publish_works_when_the_node_has_two_addresses(home, start_node, zone, age):
    api, store = start_node("dmp.example.com")
    _announce(zone, f"http://example.com:{api.port}", age=age)
    _init(f"http://example.com:{api.port}")
    _register(f"dmp.example.com:{api.port}")

    assert _publish() == 0
    assert len(_names(store)) == 1


def test_an_address_that_only_claims_to_be_the_node_gets_nothing(
    home, start_node, zone
):
    """The other server lies about its name. The zone says where the node is."""
    mine, _ = start_node("dmp.example.com")
    liar, _ = start_node("dmp.example.com")
    _announce(zone, f"http://dmp.example.com:{mine.port}")
    _init(f"http://example.com:{liar.port}")
    _register(f"dmp.example.com:{mine.port}")

    assert nt.bearer_for_endpoint("http://dmp.example.com")
    assert nt.bearer_for_endpoint("http://example.com") is None


@pytest.mark.parametrize("problem", ["missing", "forged", "expired", "dns fails"])
def test_no_link_without_a_good_record_in_the_zone(
    home, start_node, zone, problem, monkeypatch
):
    api, _ = start_node("dmp.example.com")
    address = f"http://example.com:{api.port}"
    if problem == "forged":
        _announce(zone, address, at="scratch.example")
        [wire] = zone.query_txt_record("_dnsmesh-heartbeat.scratch.example")
        flipped = wire[:-8] + ("A" if wire[-8] != "A" else "B") + wire[-7:]
        zone.publish_txt_record("_dnsmesh-heartbeat.dmp.example.com", flipped)
    elif problem == "expired":
        _announce(zone, address, age=86500)
    elif problem == "dns fails":

        def fail(name):
            raise OSError("no network")

        monkeypatch.setattr(zone, "query_txt_record", fail)
    _init(address)
    _register(f"dmp.example.com:{api.port}")

    assert nt.bearer_for_endpoint("http://dmp.example.com")
    assert nt.bearer_for_endpoint("http://example.com") is None


def test_token_is_not_sent_to_a_different_node(home, start_node, zone, capsys):
    mine, _ = start_node("dmp.example.com")
    other, _ = start_node("other.example")
    _announce(zone, f"http://example.com:{other.port}")
    _init(f"http://example.com:{other.port}")
    _register(f"dmp.example.com:{mine.port}")

    # The token exists, so an empty answer below is a refusal to share it.
    assert nt.bearer_for_endpoint(f"http://dmp.example.com:{mine.port}")
    assert nt.bearer_for_endpoint(f"http://example.com:{other.port}") is None
    assert "will not be sent to example.com" in capsys.readouterr().out


def test_a_redirect_does_not_prove_it_is_the_same_node(home, start_node, zone):
    """An address that only forwards to the node must not get the token."""
    api, _ = start_node("dmp.example.com")

    class Forward(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header(
                "Location", f"http://dmp.example.com:{api.port}{self.path}"
            )
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Forward)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        _announce(zone, f"http://example.com:{server.server_port}")
        _init(f"http://example.com:{server.server_port}")
        _register(f"dmp.example.com:{api.port}")
        assert nt.bearer_for_endpoint("http://dmp.example.com")
        assert nt.bearer_for_endpoint("http://example.com") is None
    finally:
        server.shutdown()
        server.server_close()


def test_https_registration_does_not_trust_a_plain_http_endpoint(monkeypatch):
    """Over plain http anybody on the network could claim to be the node."""

    def no_request(*args, **kwargs):
        raise AssertionError("asked a plain http endpoint")

    monkeypatch.setattr("requests.get", no_request)
    assert not cli._endpoint_is_node("http://dnsmesh.io", "dmp.dnsmesh.io", "https")


def test_missing_token_says_so_and_names_the_hosts(home, start_node, capsys):
    api, _ = start_node("dmp.example.com")
    _init(f"http://example.com:{api.port}")
    nt.save_token("elsewhere.example", token="secret-value", subject="alice@x")
    capsys.readouterr()

    assert _publish() != 0
    err = capsys.readouterr().err
    assert "no token was sent" in err
    assert "example.com" in err
    assert "elsewhere.example" in err
    assert "dnsmesh register --node example.com" in err
    assert "secret-value" not in err


def test_rejected_token_is_not_reported_as_missing(home, start_node, capsys):
    api, _ = start_node("dmp.example.com")
    _init(f"http://example.com:{api.port}")
    nt.save_token("example.com", token="dmp_v1_wrong", subject="alice@x")
    capsys.readouterr()

    assert _publish() != 0
    err = capsys.readouterr().err
    assert "HTTP 401" in err
    assert "no token was sent" not in err


def test_expired_token_is_named_as_expired(home, start_node, capsys):
    api, _ = start_node("dmp.example.com")
    _init(f"http://example.com:{api.port}")
    nt.save_token("example.com", token="t", subject="alice@x", expires_at=1)
    capsys.readouterr()

    assert _publish() != 0
    assert "has expired" in capsys.readouterr().err


def test_register_saves_the_token_under_the_config_home(home, start_node, tmp_path):
    api, _ = start_node("dmp.example.com")
    _init(f"http://example.com:{api.port}")
    _register(f"dmp.example.com:{api.port}")

    assert (home / "tokens" / "dmp.example.com.json").exists()
    assert not (tmp_path / "user" / ".dmp" / "tokens").exists()


def test_token_left_in_the_old_place_is_pointed_out(home, start_node, tmp_path, capsys):
    """Before this fix, DMP_CONFIG_HOME users got their token saved there."""
    api, _ = start_node("dmp.example.com")
    _init(f"http://example.com:{api.port}")
    old = tmp_path / "user" / ".dmp" / "tokens"
    old.mkdir(parents=True)
    (old / "example.com.json").write_text(json.dumps({"token": "t"}))
    capsys.readouterr()

    assert _publish() != 0
    assert str(old / "example.com.json") in capsys.readouterr().err


class TestLinkedEndpoints:
    @pytest.fixture(autouse=True)
    def tokens(self, tmp_path, monkeypatch):
        monkeypatch.setenv("DMP_TOKENS_HOME", str(tmp_path / "t"))

    def _save(self, monkeypatch, at, host, token, **kw):
        monkeypatch.setattr(nt.time, "time", lambda: at)
        nt.save_token(host, token=token, subject="a@x", **kw)

    @pytest.mark.parametrize("newest", ["direct", "linked"])
    def test_the_newest_registration_wins(self, monkeypatch, newest):
        """Registering again revokes the token before it."""
        times = {"direct": 100, "linked": 100}
        times[newest] = 200
        self._save(monkeypatch, times["direct"], "a.example", "direct")
        self._save(
            monkeypatch,
            times["linked"],
            "b.example",
            "linked",
            endpoints=["a.example"],
        )
        assert nt.bearer_for_endpoint("https://a.example") == newest

    def test_forgetting_the_token_also_ends_the_link(self):
        nt.save_token("b.example", token="t", subject="a@x", endpoints=["a.example"])
        assert nt.bearer_for_endpoint("https://a.example") == "t"
        nt.delete_token("b.example")
        assert nt.bearer_for_endpoint("https://a.example") is None

    @pytest.mark.parametrize("bad", ["a.example", {"a.example": 1}, 7, None])
    def test_a_malformed_link_is_ignored(self, bad):
        path = nt.save_token("b.example", token="t", subject="a@x")
        body = json.loads(path.read_text())
        body["endpoints"] = bad
        path.write_text(json.dumps(body))
        assert nt.bearer_for_endpoint("https://b.example") == "t"
        assert nt.bearer_for_endpoint("https://a.example") is None
