import base64
import json
from pathlib import Path

import pytest

from dmp.core.crypto import DMPCrypto
from dmp.core.identity import identity_domain
from dmp.core.wall import (
    RECORD_PREFIX,
    WallPost,
    text_problem,
    wall_rrset_name,
)

VECTOR = Path(__file__).parent / "vectors" / "wall_v1.json"


def _post(crypto, text="hello wall"):
    return WallPost(
        post_id=bytes(range(16)),
        ts=1766188800,
        username="alice",
        zone="example.com",
        ed25519_spk=crypto.get_signing_public_key_bytes(),
        text=text,
    )


def test_round_trip_sign_and_verify():
    crypto = DMPCrypto()
    post = _post(crypto)
    wire = post.sign(crypto)
    assert wire.startswith(RECORD_PREFIX)
    assert WallPost.parse_and_verify(wire) == post
    assert post.author == "alice@example.com"
    assert post.post_id_hex == bytes(range(16)).hex()


def test_tampered_text_fails_verify():
    crypto = DMPCrypto()
    wire = _post(crypto).sign(crypto)
    raw = bytearray(base64.b64decode(wire[len(RECORD_PREFIX) :]))
    # text sits just before the 64-byte signature
    raw[-65] ^= 0x01
    tampered = RECORD_PREFIX + base64.b64encode(bytes(raw)).decode("ascii")
    assert WallPost.parse_and_verify(tampered) is None


def test_wrong_prefix_and_bad_base64_return_none():
    assert WallPost.parse_and_verify("v=dmp1;t=identity;d=AAAA") is None
    assert WallPost.parse_and_verify(RECORD_PREFIX + "!!!") is None


def test_trailing_bytes_rejected():
    crypto = DMPCrypto()
    body = _post(crypto).to_body_bytes()
    with pytest.raises(ValueError):
        WallPost.from_body_bytes(body + b"\x00")


def test_text_problem_counts_characters():
    assert text_problem("é" * 280, 280) is None
    assert text_problem("😀" * 280, 280) is None
    assert text_problem("😀" * 281, 280) == "too_long"
    assert text_problem("  \n ", 280) == "empty"
    assert text_problem("a\x07b", 280) == "control_chars"
    assert text_problem("line1\nline2", 280) is None


def test_wall_rrset_name():
    assert wall_rrset_name("alice", "example.com") == "wall." + identity_domain(
        "alice", "example.com"
    )


def test_vector_file_matches():
    vec = json.loads(VECTOR.read_text())
    crypto = DMPCrypto.from_private_bytes(bytes.fromhex(vec["seed_hex"]))
    p = vec["post"]
    post = WallPost(
        post_id=bytes.fromhex(p["post_id_hex"]),
        ts=p["ts"],
        username=p["username"],
        zone=p["zone"],
        ed25519_spk=crypto.get_signing_public_key_bytes(),
        text=p["text"],
    )
    assert post.sign(crypto) == vec["wire"]
    assert WallPost.parse_and_verify(vec["wire"]) == post


def test_shared_username_pattern():
    from dmp.core.wall import USERNAME_RE

    assert USERNAME_RE.fullmatch("alice.b-c_9")
    for bad in ("", "al\u202eice", "al@ice", "Alice", "-a", "a" * 65, "a\n"):
        assert not USERNAME_RE.fullmatch(bad)


def test_codec_enforces_character_ceiling(monkeypatch):
    from dmp.core import wall

    crypto = DMPCrypto.from_private_bytes(bytes.fromhex("11" * 32))
    assert WallPost.parse_and_verify(
        _post(crypto, "x" * wall.MAX_CHARS_HARD).sign(crypto)
    )
    with pytest.raises(ValueError):
        _post(crypto, "x" * (wall.MAX_CHARS_HARD + 1)).sign(crypto)
    # A wire made by a codec with a higher ceiling does not parse.
    with monkeypatch.context() as m:
        m.setattr(wall, "MAX_CHARS_HARD", 2000)
        long_wire = _post(crypto, "x" * 1500).sign(crypto)
    assert WallPost.parse_and_verify(long_wire) is None
