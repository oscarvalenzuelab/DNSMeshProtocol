"""Signed public wall posts for DMP.

A wall post is a short public text signed by the author's Ed25519 key.
Anyone can verify it against the signing key embedded in the post; whether
that key belongs to the claimed ``username@zone`` is a separate check the
caller makes against the author's identity record.

Wire format, one DNS TXT value:

    v=dmp1;t=wall;d=<b64(body || sig)>

body (integers big-endian):
    MAGIC(7) | post_id(16) | ts u64(8)
    | ulen u8 | username utf-8
    | zlen u8 | zone utf-8 (lowercase, no trailing dot)
    | ed25519_spk(32) | tlen u16 | text utf-8

sig = Ed25519 signature over body (64 bytes).
"""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass
from typing import Optional

from dmp.core.crypto import DMPCrypto
from dmp.core.identity import identity_domain

RECORD_PREFIX = "v=dmp1;t=wall;d="
MAGIC = b"DMPWL01"
# Wire-level ceiling in characters; the node's policy limit is lower.
MAX_CHARS_HARD = 1000

# The wall's username rule, stricter than registration. Authors must match it in full, here and on
# every peer, so a name cannot carry format, bidi or separator characters.
USERNAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")

_SIG_LEN = 64
_POST_ID_LEN = 16
_SPK_LEN = 32
_TS_LEN = 8
_MAX_TEXT_BYTES = MAX_CHARS_HARD * 4


@dataclass(frozen=True)
class WallPost:
    post_id: bytes
    ts: int
    username: str
    zone: str
    ed25519_spk: bytes
    text: str

    @property
    def post_id_hex(self) -> str:
        return self.post_id.hex()

    @property
    def author(self) -> str:
        return f"{self.username}@{self.zone}"

    def to_body_bytes(self) -> bytes:
        if len(self.post_id) != _POST_ID_LEN:
            raise ValueError("post_id must be 16 bytes")
        if len(self.ed25519_spk) != _SPK_LEN:
            raise ValueError("ed25519_spk must be 32 bytes")
        if not 0 <= self.ts < 1 << 64:
            raise ValueError("ts out of range")
        name = self.username.encode("utf-8")
        zone = self.zone.encode("utf-8")
        text = self.text.encode("utf-8")
        if not name or len(name) > 255:
            raise ValueError("username must be 1..255 utf-8 bytes")
        if not zone or len(zone) > 255:
            raise ValueError("zone must be 1..255 utf-8 bytes")
        if len(text) > _MAX_TEXT_BYTES:
            raise ValueError("text too long")
        if len(self.text) > MAX_CHARS_HARD:
            raise ValueError(f"text over {MAX_CHARS_HARD} characters")
        return (
            MAGIC
            + self.post_id
            + self.ts.to_bytes(_TS_LEN, "big")
            + len(name).to_bytes(1, "big")
            + name
            + len(zone).to_bytes(1, "big")
            + zone
            + self.ed25519_spk
            + len(text).to_bytes(2, "big")
            + text
        )

    @classmethod
    def from_body_bytes(cls, b: bytes) -> "WallPost":
        if not b.startswith(MAGIC):
            raise ValueError("wrong magic")
        pos = len(MAGIC)

        def take(n: int) -> bytes:
            nonlocal pos
            if pos + n > len(b):
                raise ValueError("body runs past the end")
            chunk = b[pos : pos + n]
            pos += n
            return chunk

        post_id = take(_POST_ID_LEN)
        ts = int.from_bytes(take(_TS_LEN), "big")
        username = take(take(1)[0]).decode("utf-8")
        zone = take(take(1)[0]).decode("utf-8")
        spk = take(_SPK_LEN)
        tlen = int.from_bytes(take(2), "big")
        if tlen > _MAX_TEXT_BYTES:
            raise ValueError("text length over the ceiling")
        text = take(tlen).decode("utf-8")
        if len(text) > MAX_CHARS_HARD:
            raise ValueError("text over the character ceiling")
        if pos != len(b):
            raise ValueError("trailing bytes")
        return cls(
            post_id=post_id,
            ts=ts,
            username=username,
            zone=zone,
            ed25519_spk=spk,
            text=text,
        )

    def sign(self, crypto: DMPCrypto) -> str:
        """Return the wire-format TXT value, signed by `crypto`."""
        body = self.to_body_bytes()
        signature = crypto.sign_data(body)
        return f"{RECORD_PREFIX}{base64.b64encode(body + signature).decode('ascii')}"

    @classmethod
    def parse_and_verify(cls, wire: str) -> Optional["WallPost"]:
        """Parse a wall TXT value; None on malformed input or bad signature.

        The signature is checked against the embedded ``ed25519_spk`` only.
        """
        if not wire.startswith(RECORD_PREFIX):
            return None
        try:
            raw = base64.b64decode(wire[len(RECORD_PREFIX) :], validate=True)
        except Exception:
            return None
        if len(raw) < _SIG_LEN + 1:
            return None
        body, signature = raw[:-_SIG_LEN], raw[-_SIG_LEN:]
        try:
            post = cls.from_body_bytes(body)
        except ValueError:
            return None
        if not DMPCrypto.verify_signature(body, signature, post.ed25519_spk):
            return None
        return post


def wall_rrset_name(username: str, zone: str) -> str:
    return "wall." + identity_domain(username, zone)


def wall_index_name(zone: str) -> str:
    return f"_dnsmesh-wall.{zone}"


def text_problem(text: str, max_chars: int) -> Optional[str]:
    """Return "empty", "too_long", "control_chars", or None if the text is fine.

    Length is counted in characters (code points), not bytes. Newline is the
    only control character allowed.
    """
    if not text.strip():
        return "empty"
    if len(text) > max_chars:
        return "too_long"
    for ch in text:
        if ch != "\n" and unicodedata.category(ch) in ("Cc", "Cs"):
            return "control_chars"
    return None
