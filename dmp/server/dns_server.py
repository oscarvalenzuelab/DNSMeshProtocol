"""Minimal UDP DNS server for DMP.

Answers TXT queries from a DNSRecordReader. Not a full recursive or
authoritative server — it only handles the one RR type DMP uses (TXT) and
returns NXDOMAIN or empty answers for everything else.

Values longer than 255 bytes are split across multiple TXT strings per record,
which is the wire-format way to carry >255-byte data in a TXT record. Most
clients (including dnspython's resolver) concatenate multi-string TXT values
transparently.

Port 53 is privileged on Linux. Default port is 5353 (dev-friendly); operators
can remap in Docker with `-p 53:5353/udp` or grant CAP_NET_BIND_SERVICE.

M9.2.1 — DNS UPDATE
-------------------
When the server is constructed with both a ``writer`` and a ``tsig_keyring``,
it also accepts RFC 2136 UPDATE messages signed with TSIG (RFC 8945). The
update flow:

  1. Parse incoming wire under the supplied keyring. dnspython raises on any
     TSIG failure (bad key, bad signature, bad time) — we map those to
     NOTAUTH and never touch the writer.
  2. Validate the zone in the UPDATE's zone section against ``allowed_zones``.
     A request to update a zone we don't claim authority for gets NOTAUTH.
  3. For each TXT RR in the update section, optionally consult
     ``update_authorizer`` (key_name, op, name) to gate per-key scope. M9.2.2
     plugs a real authorizer in here; without one, every record is allowed
     once TSIG passed.
  4. Apply ADD / DELETE through the supplied ``DNSRecordWriter``. Non-TXT RRs
     are ignored (we only manage TXT).

Updates without TSIG are REFUSED. Updates with a key the keyring doesn't
recognize land as NOTAUTH (TSIG verification failure path).
"""

from __future__ import annotations

import logging
import re
import socketserver
import threading
import time
from typing import TYPE_CHECKING, Callable, List, Optional, Sequence, Set, Tuple

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.NS
import dns.rdtypes.ANY.SOA
import dns.rdtypes.ANY.TSIG
import dns.rdtypes.ANY.TXT
import dns.rdtypes.IN.A
import dns.rdtypes.IN.AAAA
import dns.rrset
import dns.tsig

from dmp.core.wall import (
    USERNAME_RE,
    WallPost,
    text_problem,
    wall_index_name,
    wall_rrset_name,
)
from dmp.network.base import DNSRecordReader, DNSRecordWriter
from dmp.server.metrics import REGISTRY
from dmp.server.rate_limit import RateLimit, TokenBucketLimiter
from dmp.server.wall_policy import WallPolicy

if TYPE_CHECKING:
    from dmp.server.wall_store import WallStore

log = logging.getLogger(__name__)

MAX_TXT_STRING = 255
DEFAULT_TTL = 60
# Cap on the lifetime an anonymous claim record may be published with.
# Mirrors the operator's HTTP-side ``max_ttl`` (M5.5 default 1 day) so
# a sender can't write a far-future ``exp`` and have the provider host
# the record indefinitely. Operator override via DMP_CLAIM_MAX_TTL.
DEFAULT_CLAIM_MAX_TTL = 86_400
# Resource caps applied to TSIG-authorized UPDATE writes — same
# defaults the HTTP /v1/records publish path uses (M5.5 history).
# Codex round-16 P1: without these, a registered user could bypass
# operator storage policy via DNS UPDATE.
DEFAULT_UPDATE_MAX_TTL = 86_400 * 7
DEFAULT_UPDATE_MAX_VALUE_BYTES = 16_384
DEFAULT_UPDATE_MAX_VALUES_PER_NAME = 256
# A prekey may live a week even where the operator's cap is a day. Senders
# need a prekey from a recipient who has not opened the app for a while;
# without one they fall back to the long-term key and lose forward secrecy.
PREKEY_MAX_TTL = 86_400 * 7
_PREKEY_OWNER_RE = re.compile(r"prekeys\.id-[0-9a-f]{12}\.")
# Served TTL for wall names, and how far ahead of our clock a post's
# timestamp may be.
DEFAULT_WALL_TTL = 300
WALL_CLOCK_SKEW_SECONDS = 300
_WALL_OWNER_RE = re.compile(r"wall\.id-[0-9a-f]{16}")


def _split_for_txt_strings(value: str, max_len: int = MAX_TXT_STRING) -> list[bytes]:
    """Split a long value into ≤255-byte pieces so it fits TXT wire format."""
    raw = value.encode("utf-8")
    return [raw[i : i + max_len] for i in range(0, len(raw), max_len)] or [b""]


# M9.2.1 — UPDATE authorizer signature.
#
# Called once per RR in an incoming UPDATE after TSIG passed and the zone
# was accepted. ``key_name`` is the dnspython Name of the TSIG key used to
# authenticate the request (so the authorizer can scope a key to a subject
# / zone subtree). ``op`` is one of "add" or "delete". ``name`` is the
# fully-qualified owner name being modified. Returning False rejects just
# that RR with REFUSED for the whole UPDATE — partial application would
# leave the zone in an unpredictable state.
UpdateAuthorizer = Callable[[dns.name.Name, str, str], bool]


def _normalize_zone(zone: str) -> str:
    """Lowercase, strip trailing dots — matches the way owner names land
    after ``dns.name.Name.to_text(omit_final_dot=True)``."""
    return (zone or "").strip().rstrip(".").lower()


def _ttl_cap_for(owner: str, max_ttl: int) -> int:
    """The longest TTL an UPDATE may give ``owner``. Prekey names get at
    least ``PREKEY_MAX_TTL``; every other name gets the operator's cap."""
    if _PREKEY_OWNER_RE.match(_normalize_zone(owner) + "."):
        return max(max_ttl, PREKEY_MAX_TTL)
    return max_ttl


def is_wall_owner(owner: str, zone: str) -> bool:
    """True iff ``owner`` is ``wall.id-<16 hex>.<zone>`` (case-insensitive)."""
    o = _normalize_zone(owner)
    z = _normalize_zone(zone)
    if not z or not o.endswith("." + z):
        return False
    return _WALL_OWNER_RE.fullmatch(o[: -len(z) - 1]) is not None


def _name_under_zone(name: str, zone: str) -> bool:
    """True iff ``name`` is the zone itself or a strict subdomain of it."""
    n = _normalize_zone(name)
    z = _normalize_zone(zone)
    if not z:
        return False
    return n == z or n.endswith("." + z)


# ---------------------------------------------------------------------------
# M9.2.6 — un-TSIG'd claim-record publish surface.
#
# The on-zone owner pattern for first-contact claim records is
# ``claim-{slot}.mb-{hash12(recipient_id)}.{provider_zone}``. The TXT
# value is a signed ``ClaimRecord`` — the Ed25519 sender signature
# IS the on-zone authentication, so requiring TSIG on top of that
# would be redundant AND would break first-contact reach (a sender
# almost never has a TSIG account on the recipient's claim provider).
# Other write surfaces stay TSIG-only; the unauthenticated path is
# narrowed to claim-record ADDs whose wire actually verifies.
# ---------------------------------------------------------------------------


def _is_claim_owner(owner: str, zone: str) -> bool:
    """True iff ``owner`` matches ``claim-<slot>.mb-<hash12>.<zone>``."""
    return _claim_owner_hash12(owner, zone) is not None


def _claim_owner_hash12(owner: str, zone: str) -> Optional[str]:
    """Return the recipient hash12 from a claim owner, or None on shape mismatch.

    Used both as the owner-shape gate (M8.3 + M10) and as the rate-limit
    bucket key — per-recipient throttling needs the hash so a noisy
    sender targeting one recipient can't burn the whole zone's budget.
    """
    n = _normalize_zone(owner)
    z = _normalize_zone(zone)
    if not z or not (n == z or n.endswith("." + z)):
        return None
    relative = n[: -len("." + z)] if n.endswith("." + z) else ""
    parts = relative.split(".")
    if len(parts) != 2:
        return None
    slot_label, mailbox_label = parts
    if not slot_label.startswith("claim-"):
        return None
    slot = slot_label[len("claim-") :]
    if not slot.isdigit():
        return None
    if not mailbox_label.startswith("mb-"):
        return None
    h = mailbox_label[len("mb-") :]
    if len(h) != 12 or not all(c in "0123456789abcdef" for c in h):
        return None
    return h


def _is_signed_claim_wire(value: Optional[str]) -> bool:
    """True iff ``value`` parses as a signed ``ClaimRecord`` wire.

    Imports ``dmp.core.claim`` lazily so the dns_server module stays
    usable in environments that haven't installed the claim layer
    (tests, minimal-build images).
    """
    return _verified_claim_record(value) is not None


def _verified_claim_record(value: Optional[str]):
    """Parse + verify a claim wire. Returns the ``ClaimRecord`` or None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        from dmp.core.claim import ClaimRecord
    except Exception:
        return None
    try:
        return ClaimRecord.parse_and_verify(value)
    except Exception:
        return None


def _claim_within_lifetime_cap(value: str, *, max_ttl: int, now: int) -> bool:
    """True iff the wire's ``exp - now`` and the requested DNS TTL
    both stay under ``max_ttl``.

    Stops a sender from publishing a 10-year claim that pins a
    provider's RRset until expiry. Mirrors the M5.5 HTTP path's
    ``max_ttl`` enforcement (codex round-9 P2).
    """
    rec = _verified_claim_record(value)
    if rec is None:
        return False
    if max_ttl <= 0:
        return True
    return int(rec.exp) - int(now) <= int(max_ttl)


class _DMPRequestHandler(socketserver.DatagramRequestHandler):
    """Handles one UDP DNS query per call."""

    server: "_ThreadingUDPServer"  # set by socketserver

    def handle(self) -> None:
        # Thin: framing-specific (UDP datagram → bytes). Heavy
        # lifting (rate-limit, TSIG verify, response building) is in
        # ``_process_dns_query`` so the TCP handler can share it.
        #
        # Write through ``self.wfile`` rather than calling
        # ``sock.sendto`` directly. ``DatagramRequestHandler.finish()``
        # (overridden below) emits a single ``sendto`` from wfile.
        # The previous approach (direct sendto + empty wfile) caused
        # finish() to ship a 0-byte UDP packet right after every
        # legitimate response. dnspython on the receive side ignored
        # the duplicate (it accepts the first valid datagram), but
        # tcpdump flagged it as malformed and the empty trailer
        # wasted a round-trip's worth of NIC + kernel time on every
        # query.
        data, _sock = self.request
        client_ip = self.client_address[0]
        response_bytes = _process_dns_query(self, data, client_ip, transport="udp")
        if response_bytes is not None:
            self.wfile.write(response_bytes)

    def finish(self) -> None:
        # Override ``DatagramRequestHandler.finish`` so silent-drop
        # paths (rate-limited query, unparseable wire, etc.) don't
        # emit a 0-byte UDP packet. The base class unconditionally
        # ``sendto(self.wfile.getvalue(), ...)`` regardless of whether
        # the handler wrote anything, which surfaced as malformed
        # trailer datagrams that waste bandwidth and reveal a live
        # listener for queries that should look ignored.
        payload = self.wfile.getvalue()
        if payload:
            self.socket.sendto(payload, self.client_address)

    @staticmethod
    def _stub_response(data: bytes, rcode_value: int) -> Optional[bytes]:
        """Build a minimal response wire from a request whose body we
        couldn't fully parse (e.g. TSIG verification rejected it).

        We can't ``make_response`` on a parsed message because dnspython
        refused to parse the request — it raises rather than handing us
        a partial ``Message``. So we construct the 12-byte DNS header by
        hand: same ID and opcode as the request, QR=1, AA=0, all section
        counts zero, RCODE set to the supplied value. No question or
        answer payload — that's a valid NOTAUTH response per RFC 2136
        §3.8.
        """
        if len(data) < 12:
            return None
        msg_id = data[0:2]
        # Byte 2 carries QR (top bit) and opcode (next 4 bits) and AA,TC,RD.
        opcode = (data[2] >> 3) & 0x0F
        flag0 = 0x80 | (opcode << 3)  # QR=1, opcode=opcode, AA=0, TC=0, RD=0
        flag1 = rcode_value & 0x0F
        return bytes(msg_id) + bytes([flag0, flag1, 0, 0, 0, 0, 0, 0, 0, 0])

    def _build_apex_soa_rrset(self, owner_name: dns.name.Name):
        """Construct the apex SOA RR or return None when the operator
        hasn't configured both ``apex_ns`` and ``apex_soa_rname``.

        Used in two places:
          1. As the ANSWER for an SOA query at the apex.
          2. In the AUTHORITY section of every NXDOMAIN / NODATA
             response (RFC 2308 §3 — required so resolvers know how
             long to negative-cache the answer; without it strict
             resolvers like Google may treat the response as
             malformed and propagate the negative state up the tree
             via RFC 8020 NXDOMAIN-cut, poisoning every descendant
             name).
        """
        apex_ns = getattr(self.server, "apex_ns", None)
        apex_rname = getattr(self.server, "apex_soa_rname", None)
        if not apex_ns or not apex_rname:
            return None
        ttl = self.server.ttl
        # SOA RFC 1035 §3.3.13. SERIAL is per-second wall clock
        # (monotonic for the next ~70 years inside the 32-bit
        # serial-number arithmetic window of RFC 1982), REFRESH/
        # RETRY/EXPIRE are BIND operator defaults, MINIMUM matches
        # our standard TTL — and per RFC 2308 §5 also caps the
        # negative-caching window for NXDOMAIN/NODATA answers.
        return dns.rrset.from_rdata(
            owner_name,
            ttl,
            dns.rdtypes.ANY.SOA.SOA(
                rdclass=dns.rdataclass.IN,
                rdtype=dns.rdatatype.SOA,
                mname=dns.name.from_text(apex_ns),
                rname=dns.name.from_text(apex_rname),
                serial=int(time.time()),
                refresh=3600,
                retry=600,
                expire=604800,
                minimum=ttl,
            ),
        )

    def _attach_negative_authority(self, response: dns.message.Message) -> None:
        """Append the apex SOA to a negative response's AUTHORITY
        section. RFC 2308 §3 requires this for both NXDOMAIN and
        NODATA. Skipped silently when no apex zone is configured —
        in that mode the server is operating in "TXT-only legacy"
        and there's no SOA to point at."""
        apex_zone = getattr(self.server, "apex_zone", None) or ""
        if not apex_zone:
            return
        soa = self._build_apex_soa_rrset(dns.name.from_text(apex_zone))
        if soa is not None:
            response.authority.append(soa)

    def _wall_txt_values(self, qname: str) -> Optional[List[str]]:
        """TXT values for a wall name, or None when ``qname`` is not one.

        ``_dnsmesh-wall.<zone>`` is the index of this node's recent local
        posts; ``wall.id-<hash>.<zone>`` is one local author's posts.
        """
        store = getattr(self.server, "wall_store", None)
        if store is None:
            return None
        zones = list(getattr(self.server, "allowed_zones", None) or ())
        apex_zone = getattr(self.server, "apex_zone", None)
        if apex_zone:
            zones.append(apex_zone)
        now = int(time.time())
        for zone in zones:
            zone_n = _normalize_zone(zone)
            if not zone_n:
                continue
            if qname == wall_index_name(zone_n):
                return store.index_wires(zone_n, now)
            if is_wall_owner(qname, zone_n):
                username = store.local_author_for_owner(qname, zone_n)
                if username is None:
                    return []
                return store.local_wires_for(username, zone_n, now)
        return None

    def _build_response(self, query: dns.message.Message) -> dns.message.Message:
        reader: DNSRecordReader = self.server.reader
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA  # authoritative answer

        if not query.question:
            response.set_rcode(dns.rcode.FORMERR)
            return response

        # Only handle the first question (standard DNS behavior).
        question = query.question[0]
        qname = question.name.to_text(omit_final_dot=True)
        qname_lookup = _normalize_zone(qname)

        # Apex address + zone-meta records — answer at the served-zone
        # apex with operator-configured values. Strict recursive
        # resolvers (Google 8.8.8.8, Level3 4.2.2.x) re-resolve the
        # NS-target name out-of-bailiwick rather than trusting the
        # parent zone's glue, AND validate that the auth advertises
        # SOA + NS at its own apex. If either of those queries comes
        # back empty (NOERROR/0-answer), they mark the whole zone as
        # a "lame delegation" and NXDOMAIN every name under it.
        # Lenient resolvers (Cloudflare, Quad9) skip the validation
        # step, which is why this bug hides in casual testing.
        #
        # Operator config (all optional, all gated on the served zone
        # being known via DMP_DOMAIN):
        #   DMP_DNS_APEX_A / DMP_DNS_APEX_AAAA — public address(es)
        #   DMP_DNS_APEX_NS                    — NS hostname (e.g. ns1.<parent>)
        #   DMP_DNS_APEX_SOA_RNAME             — SOA RNAME (operator email-as-name)
        apex_zone = getattr(self.server, "apex_zone", None) or ""
        is_apex = bool(apex_zone) and qname_lookup == _normalize_zone(apex_zone)
        if is_apex:
            ttl = self.server.ttl
            if question.rdtype == dns.rdatatype.A:
                apex_a = getattr(self.server, "apex_a", None)
                if apex_a:
                    response.answer.append(
                        dns.rrset.from_rdata(
                            question.name,
                            ttl,
                            dns.rdtypes.IN.A.A(
                                rdclass=dns.rdataclass.IN,
                                rdtype=dns.rdatatype.A,
                                address=apex_a,
                            ),
                        )
                    )
                    return response
                # Fall through to NODATA below.
            elif question.rdtype == dns.rdatatype.AAAA:
                apex_aaaa = getattr(self.server, "apex_aaaa", None)
                if apex_aaaa:
                    response.answer.append(
                        dns.rrset.from_rdata(
                            question.name,
                            ttl,
                            dns.rdtypes.IN.AAAA.AAAA(
                                rdclass=dns.rdataclass.IN,
                                rdtype=dns.rdatatype.AAAA,
                                address=apex_aaaa,
                            ),
                        )
                    )
                    return response
            elif question.rdtype == dns.rdatatype.NS:
                apex_ns = getattr(self.server, "apex_ns", None)
                if apex_ns:
                    response.answer.append(
                        dns.rrset.from_rdata(
                            question.name,
                            ttl,
                            dns.rdtypes.ANY.NS.NS(
                                rdclass=dns.rdataclass.IN,
                                rdtype=dns.rdatatype.NS,
                                target=dns.name.from_text(apex_ns),
                            ),
                        )
                    )
                    return response
            elif question.rdtype == dns.rdatatype.SOA:
                soa = self._build_apex_soa_rrset(question.name)
                if soa is not None:
                    response.answer.append(soa)
                    return response

        # Below this point we're answering NEGATIVELY (no records or
        # wrong type for this name). Pick NXDOMAIN vs NODATA carefully:
        #
        #   - NODATA (NOERROR + 0 answer): the NAME exists in our zone
        #     but has no records of the requested type. Required for
        #     the zone apex (which always exists when apex_zone is
        #     configured — we serve A/NS/SOA there) AND for any name
        #     where TXT records exist but the resolver asked for a
        #     different type.
        #
        #   - NXDOMAIN (RCODE 3): the NAME doesn't exist at all in
        #     our zone. Strict resolvers cache this aggressively
        #     (RFC 8020 NXDOMAIN-cut: a cached NXDOMAIN at any
        #     ancestor lets the resolver synthesize NXDOMAIN for
        #     EVERY descendant without re-querying us). So NXDOMAIN
        #     at the apex is catastrophic — it poisons every owner
        #     name under the zone. We only return it for genuinely-
        #     nonexistent sub-names (no TXT record on disk).
        #
        # Both responses MUST carry the apex SOA in AUTHORITY per
        # RFC 2308 §3 so the resolver knows the negative-caching TTL.
        # Without it, Google specifically discards the response or
        # treats the entire zone as broken.

        if question.rdtype != dns.rdatatype.TXT:
            # Non-TXT queries on names we don't serve other types for
            # → NODATA, never NXDOMAIN. Even a sub-name like
            # ``_typo.dmp.example A`` returns NODATA because the cost
            # of being wrong (poisoning TXT lookups via NXDOMAIN-cut)
            # is much higher than the cost of a slightly-incorrect
            # NODATA on a name that actually doesn't exist.
            self._attach_negative_authority(response)
            return response

        # Wall names are answered from the wall store only; they never
        # fall through to the general record store.
        wall_values = self._wall_txt_values(qname_lookup)
        if wall_values is not None:
            values = wall_values
        else:
            values = reader.query_txt_record(qname_lookup)
        if not values:
            if is_apex:
                # Apex name exists; just no TXT here. NODATA.
                self._attach_negative_authority(response)
                return response
            # Genuine NXDOMAIN. SOA in AUTHORITY for negative-caching
            # TTL (RFC 2308 §3) — without this Google treats the
            # response as malformed AND, if cached, RFC 8020 cut
            # would poison the whole zone. Both fixes in one call.
            response.set_rcode(dns.rcode.NXDOMAIN)
            self._attach_negative_authority(response)
            return response

        ttl = self.server.wall_ttl if wall_values is not None else self.server.ttl
        strings_per_record = [_split_for_txt_strings(v) for v in values]
        rrset = dns.rrset.from_rdata_list(
            name=question.name,
            ttl=ttl,
            rdatas=[
                dns.rdtypes.ANY.TXT.TXT(
                    rdclass=dns.rdataclass.IN,
                    rdtype=dns.rdatatype.TXT,
                    strings=strings,
                )
                for strings in strings_per_record
            ],
        )
        response.answer.append(rrset)
        return response

    # ------------------------------------------------------------------
    # M9.2.1 — UPDATE handling
    # ------------------------------------------------------------------

    def _build_update_response(self, query: dns.message.Message) -> dns.message.Message:
        """Apply an RFC 2136 UPDATE to the writer.

        Auth model (after M9.2.6):

          - The default path requires TSIG. Verified key + per-key
            scope governs which owner names the UPDATE may mutate.
          - One narrow exception: claim records at
            ``claim-N.mb-<hash12>.<zone>``. The wire ITSELF is a
            signed ``ClaimRecord`` (Ed25519); the on-zone authority
            is delegated to that signature. We accept un-TSIG'd
            UPDATEs whose ops are exclusively claim-record adds with
            verifiable wires. This lets a sender publish a first-
            contact claim at a provider it has no account on,
            without weakening any other write surface.

        Currently supported operations (RFC 2136 §2.5):
          - 2.5.1 Add to an RRset: TXT class IN, ttl > 0, with rdata
          - 2.5.4 Delete an RR from an RRset: TXT class NONE with rdata
          - 2.5.2 Delete an RRset: TXT class ANY with no rdata

        Prerequisite section (zone state assertions) is ignored for now
        — DMP records are append-only-by-content (publish_txt_record is
        idempotent), so a client doesn't need prereqs to write safely.
        """
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA

        writer = self.server.writer
        if writer is None:
            response.set_rcode(dns.rcode.REFUSED)
            return response

        zone_rrset = query.question  # UPDATE message reuses .question
        if not zone_rrset:
            response.set_rcode(dns.rcode.FORMERR)
            return response
        zone_text = _normalize_zone(zone_rrset[0].name.to_text(omit_final_dot=True))
        allowed = self.server.allowed_zones or ()
        if not any(zone_text == _normalize_zone(z) for z in allowed):
            response.set_rcode(dns.rcode.NOTAUTH)
            return response

        # Collect ops up front so we can decide auth disposition based
        # on the FULL set, not just the first op.
        ops: List[Tuple[str, str, Optional[str], int]] = []
        for rrset in query.update:
            owner = rrset.name.to_text(omit_final_dot=True)
            # Owner names must be inside the UPDATE's declared zone
            # (RFC 2136 §3.4.1.3). Reject if not.
            if not _name_under_zone(owner, zone_text):
                response.set_rcode(dns.rcode.NOTZONE)
                return response
            if rrset.rdtype != dns.rdatatype.TXT:
                # We only manage TXT. Skip silently — a benign non-TXT
                # add/delete in a mixed UPDATE is ignored, not rejected.
                continue
            # dnspython parses UPDATE update-section RRs with the zone's
            # class (typically IN) and surfaces the wire class (NONE for
            # "delete RR from RRset", ANY for "delete RRset") on the
            # ``rrset.deleting`` attribute. ``None`` means "add".
            # Decode the wire bytes as STRICT UTF-8 — DMP record
            # values are printable ASCII (base64 + ``;``-separated
            # ``key=val``), so any non-UTF-8 bytes indicate either a
            # malformed UPDATE or an authenticated user smuggling
            # non-canonical bytes that the receive path would later
            # compare against a different Unicode form than what was
            # signed. Reject the whole UPDATE rather than apply
            # ``errors="replace"`` and persist the mangled form.
            deleting = getattr(rrset, "deleting", None)
            try:
                if deleting is None:
                    for rdata in rrset:
                        value = b"".join(rdata.strings).decode("utf-8")
                        ops.append(("add", owner, value, int(rrset.ttl) or DEFAULT_TTL))
                elif deleting == dns.rdataclass.NONE:
                    # Delete a specific RR from the RRset (rdata must match).
                    for rdata in rrset:
                        value = b"".join(rdata.strings).decode("utf-8")
                        ops.append(("delete", owner, value, 0))
                elif deleting == dns.rdataclass.ANY:
                    # Delete the entire RRset at this owner.
                    ops.append(("delete", owner, None, 0))
                else:
                    response.set_rcode(dns.rcode.FORMERR)
                    return response
            except UnicodeDecodeError:
                response.set_rcode(dns.rcode.FORMERR)
                return response

        # Public wall: a packet is either all wall names or none. Wall
        # ops skip the per-name count cap and the general writer; they
        # are validated and applied by ``_apply_wall_ops`` once the
        # TSIG authorizer has passed them.
        wall_packet = False
        if getattr(self.server, "wall_store", None) is not None and ops:
            wall_flags = [is_wall_owner(owner, zone_text) for _, owner, _, _ in ops]
            if any(wall_flags):
                if not all(wall_flags):
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
                wall_packet = True

        # Resource limits — apply to ADD ops on every UPDATE path
        # (TSIG'd or not). Codex round-16 P1: an authenticated user
        # could otherwise bypass operator storage policy
        # (max_ttl, max_value_bytes, max_values_per_name) via the
        # DNS UPDATE write surface.
        max_ttl = int(getattr(self.server, "update_max_ttl", DEFAULT_UPDATE_MAX_TTL))
        max_value_bytes = int(
            getattr(
                self.server,
                "update_max_value_bytes",
                DEFAULT_UPDATE_MAX_VALUE_BYTES,
            )
        )
        max_values_per_name = int(
            getattr(
                self.server,
                "update_max_values_per_name",
                DEFAULT_UPDATE_MAX_VALUES_PER_NAME,
            )
        )

        # Codex round-17 P2: ``max_values_per_name`` must include
        # records ALREADY at this owner, not just the adds in the
        # current packet. Otherwise N single-record UPDATEs grow the
        # RRset past the cap. We probe the writer-as-reader (most
        # writers also implement ``DNSRecordReader``) for the
        # existing count; backends that don't expose a query path
        # gracefully fall back to per-packet counting. We also check
        # the server's primary reader as a secondary source.
        def _existing_values(owner_name: str) -> List[str]:
            for src in (writer, getattr(self.server, "reader", None)):
                if src is None:
                    continue
                q = getattr(src, "query_txt_record", None)
                if not callable(q):
                    continue
                try:
                    values = q(owner_name)
                except Exception:
                    continue
                if values is not None:
                    return list(values)
            return []

        # RFC 2136 §3.4.2.3 and §3.4.2.4: deleting an RRset or an RR that
        # is not there is a no-op, not an error. The writers cannot say
        # which they mean by False: the sqlite and in-memory stores return
        # it for "nothing matched", a fanout writer for "no quorum". So a
        # False delete is checked against the store. If a store that can be
        # read says the target is gone, the delete reached its end state
        # and the UPDATE goes on. If the target is still there, or nothing
        # can be read, it stays a SERVFAIL.
        #
        # Without this a client wedged as soon as its RRset emptied: a
        # replace is "delete the RRset, then add", and the delete of an
        # RRset that had expired away answered SERVFAIL on every retry.
        # Measured on dnsmesh.io, 2026-12-23: a prekey RRset whose records
        # had all expired refused every refresh.
        def _delete_target_absent(owner_name: str, value: Optional[str]) -> bool:
            for src in (writer, getattr(self.server, "reader", None)):
                if src is None:
                    continue
                q = getattr(src, "query_txt_record", None)
                if not callable(q):
                    continue
                try:
                    values = q(owner_name)
                except Exception:
                    return False
                if not values:
                    return True
                return value is not None and value not in values
            return False

        # RFC 2136 §3.4.2.6 applies the update section in order, so the cap
        # has to be walked in order too. A delete earlier in the same packet
        # frees the slots its adds then use.
        #
        # Counting adds against the pre-packet state alone wedged the one
        # operation a client actually uses to replace its records: delete the
        # RRset, then re-add it (§2.5.2 followed by §2.5.1) in a single
        # UPDATE. The adds were judged against a store that still held
        # everything the delete was about to remove, so a name at the cap
        # refused its own replacement. A delete-only UPDATE was never
        # refused: the old loop skipped every op that was not an add, so the
        # RRset could always be shrunk, just never shrunk and refilled at
        # once. Measured on dnsmesh.io, 2026-12-22: a prekey RRset sat at 64
        # of 64 and refused every further publish, including one that
        # deleted the whole RRset first.
        # What is still at the owner as the packet is walked. The store is
        # not written until the whole UPDATE is authorized, so re-reading it
        # per op would answer with the pre-packet state every time and let
        # the SAME delete free a slot once per repetition: two copies of
        # `delete "old0"` against a full name of two would free both, and
        # the adds behind them would take the RRset past the cap. A value
        # frees its slot once, so it is removed from this set when it does.
        remaining_values: dict = {}

        def _live(owner_name: str) -> set:
            """This owner's values as the packet has left them so far.

            One source of truth, read from the store once. A separate
            running counter beside this set is two things that have to
            agree and eventually will not: a value added twice costs two
            against a counter and one in the set, so one delete of it
            leaves a count of a record that is gone, and a packet whose
            result fits the cap is refused. The size of the set is the
            number of records the name will hold, which is the only
            number the cap is about.

            The store is not written until the whole UPDATE is
            authorized, so every op must be counted from the same
            starting point, read once and then kept in step here.
            """
            if owner_name not in remaining_values:
                remaining_values[owner_name] = set(_existing_values(owner_name))
            return remaining_values[owner_name]

        def _note_delete(owner_name: str, deleted_value: Optional[str]) -> None:
            if max_values_per_name <= 0 or wall_packet:
                return
            live = _live(owner_name)
            if deleted_value is None:
                # §2.5.2, delete the RRset: nothing is left at this name.
                live.clear()
                return
            # §2.5.4, delete one RR. Only a value still there frees a slot —
            # decrementing on any delete would let a client send deletes for
            # values that were never published, or repeat one, and add past
            # the cap.
            live.discard(deleted_value)

        for op, owner, value, ttl in ops:
            if op == "delete":
                _note_delete(owner, value)
                continue
            if op != "add":
                continue
            if max_value_bytes > 0 and value is not None:
                if len(value.encode("utf-8")) > max_value_bytes:
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
            if max_ttl > 0 and ttl > _ttl_cap_for(owner, max_ttl):
                response.set_rcode(dns.rcode.REFUSED)
                return response
            if max_values_per_name > 0 and not wall_packet and value is not None:
                # Repeated adds of one value collapse into a single
                # record on the writer side, so what the cap must bound
                # is the number of distinct values this name is left
                # holding -- which is what the set counts.
                live = _live(owner)
                live.add(value)
                if len(live) > max_values_per_name:
                    response.set_rcode(dns.rcode.REFUSED)
                    return response

        # Auth disposition.
        had_tsig = bool(getattr(query, "had_tsig", False))
        key_name = getattr(query, "keyname", None)
        keyring_present = (
            self.server.tsig_keystore is not None
            or self.server.tsig_keyring is not None
        )

        if had_tsig and key_name is not None and keyring_present:
            # Standard TSIG path: per-key scope authorization.
            authorizer: Optional[UpdateAuthorizer] = self.server.update_authorizer
            if authorizer is None and self.server.tsig_keystore is not None:
                authorizer = self.server.tsig_keystore.build_authorizer()
            if authorizer is not None:
                for op, owner, _value, _ttl in ops:
                    try:
                        if not authorizer(key_name, op, owner):
                            response.set_rcode(dns.rcode.REFUSED)
                            return response
                    except Exception:
                        log.exception("update_authorizer raised; rejecting UPDATE")
                        response.set_rcode(dns.rcode.SERVFAIL)
                        return response
            if wall_packet:
                return self._apply_wall_ops(response, ops, zone_text, key_name)
        elif wall_packet:
            # Wall posts are only ever accepted under a user's TSIG key.
            response.set_rcode(dns.rcode.REFUSED)
            return response
        else:
            # Un-TSIG'd path: only the self-authenticating claim
            # surface is acceptable, AND only when the operator has
            # opted into one of the two claim-acceptance roles:
            #   - CAP_CLAIM_PROVIDER  (M8.3 first-contact provider tier;
            #     gated on DMP_CLAIM_PROVIDER)
            #   - M10 receiver-zone notifications (gated on
            #     DMP_RECEIVER_CLAIM_NOTIFICATIONS)
            #
            # Both modes use the same owner-name shape
            # ``claim-{slot}.mb-{hash12}.<served-zone>`` and the same
            # signed wire — what differs is which zone the records
            # land in (provider zone vs the recipient's home zone).
            # A node with neither flag must NOT silently become an
            # anonymous claim sink just because DNS UPDATE was turned
            # on for its own TSIG'd users (codex round-9 P2).
            claim_provider_on = bool(
                getattr(self.server, "claim_publish_enabled", False)
            )
            receiver_claim_on = bool(
                getattr(self.server, "receiver_claim_publish_enabled", False)
            )
            if not (claim_provider_on or receiver_claim_on):
                response.set_rcode(dns.rcode.REFUSED)
                return response
            if not ops:
                response.set_rcode(dns.rcode.REFUSED)
                return response
            cap = int(getattr(self.server, "claim_max_ttl", DEFAULT_CLAIM_MAX_TTL))
            now_i = int(time.time())
            claim_limiter = getattr(self.server, "claim_rate_limiter", None)
            # Codex round-3 P1: when the operator opted OUT of the M8.3
            # public first-contact provider role (DMP_CLAIM_PROVIDER=0)
            # but opted IN to M10 receiver-zone notifications, the
            # un-TSIG'd accept path MUST restrict writes to recipient
            # hashes that correspond to registered users on this zone.
            # Without that, M10 would silently re-open the public
            # write surface that DMP_CLAIM_PROVIDER=0 was supposed to
            # close. The keystore tracks the registered hash12 set
            # (each user's TSIG scope includes ``mb-{hash12}.{zone}``).
            # When BOTH flags are on (operator wants the open M8.3
            # provider tier AND M10 for their own users), the open
            # provider role wins and any signed claim is acceptable.
            allowed_recipient_hashes: Optional[set] = None
            if receiver_claim_on and not claim_provider_on:
                keystore = getattr(self.server, "tsig_keystore", None)
                if keystore is not None and hasattr(
                    keystore, "registered_recipient_hashes"
                ):
                    try:
                        allowed_recipient_hashes = keystore.registered_recipient_hashes(
                            zone_text
                        )
                    except Exception:
                        log.exception(
                            "tsig_keystore.registered_recipient_hashes raised; "
                            "treating as empty set (claim writes will be REFUSED)"
                        )
                        allowed_recipient_hashes = set()
                else:
                    # No keystore → no notion of registered users →
                    # nothing to admit. Refuse all writes rather than
                    # silently accept (defense-in-depth: M10-only mode
                    # without a registry is misconfigured).
                    allowed_recipient_hashes = set()
            applied: List[Tuple[str, str, Optional[str], int]] = []
            for op, owner, value, ttl in ops:
                if op != "add":
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
                hash12 = _claim_owner_hash12(owner, zone_text)
                if hash12 is None:
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
                if (
                    allowed_recipient_hashes is not None
                    and hash12 not in allowed_recipient_hashes
                ):
                    log.info(
                        "M10-only claim UPDATE rejected: hash %s not "
                        "in registered users for zone=%s",
                        hash12,
                        zone_text,
                    )
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
                if not _claim_within_lifetime_cap(value, max_ttl=cap, now=now_i):
                    # Wire wasn't a verifiable claim OR claim's exp is
                    # past the operator's lifetime cap — REFUSE rather
                    # than silently accept a far-future record that
                    # would pin the RRset against retention policy
                    # (codex round-9 P2).
                    response.set_rcode(dns.rcode.REFUSED)
                    return response
                # Per-recipient-hash rate limit (M10 spec). Keyed on
                # the hash12 in the owner name so a single noisy sender
                # / recipient combo can't burn the whole zone's budget.
                # Exhaustion is SERVFAIL (transient backoff signal),
                # distinct from REFUSED for shape violations — a
                # legitimate sender can retry later, a forgery cannot.
                if claim_limiter is not None and not claim_limiter.allow(hash12):
                    log.info(
                        "claim UPDATE rate-limited for recipient hash %s "
                        "(zone=%s) — answering SERVFAIL",
                        hash12,
                        zone_text,
                    )
                    response.set_rcode(dns.rcode.SERVFAIL)
                    return response
                # Clamp the requested DNS TTL to the operator's cap so a
                # client can't request a 10-year cache lifetime.
                clamped_ttl = (
                    min(int(ttl) if ttl else DEFAULT_TTL, cap) if cap else int(ttl)
                )
                applied.append((op, owner, value, clamped_ttl))
            ops = applied

        # A store that can apply the whole UPDATE in one transaction gets
        # it in one call. A prekey refresh is a delete-everything-then-add
        # replace; applied op by op, a failure part way left the RRset
        # half replaced or empty, and senders then fell back to the
        # long-term key.
        apply_batch = getattr(writer, "apply_txt_ops", None)
        if callable(apply_batch):
            try:
                ok = bool(apply_batch(list(ops)))
            except Exception:
                log.exception("writer raised during batch UPDATE apply; SERVFAIL")
                ok = False
            if not ok:
                log.info(
                    "batch UPDATE apply failed for %d op(s); nothing changed, "
                    "answering SERVFAIL",
                    len(ops),
                )
                response.set_rcode(dns.rcode.SERVFAIL)
            return response

        for op, owner, value, ttl in ops:
            try:
                if op == "add" and value is not None:
                    ok = writer.publish_txt_record(owner, value, ttl=ttl)
                elif op == "delete":
                    ok = writer.delete_txt_record(owner, value=value)
                    if not ok and _delete_target_absent(owner, value):
                        ok = True
                else:
                    ok = False
            except Exception:
                log.exception("writer raised during UPDATE apply; SERVFAIL")
                response.set_rcode(dns.rcode.SERVFAIL)
                return response
            # Codex round-12 P1 + round-16 P2: a writer that returns
            # False (e.g. cluster fanout missing quorum, transport
            # error against a peer) means the record DID NOT persist.
            # Returning NOERROR would silently lose the write — the
            # sender treats the UPDATE as committed and never retries.
            # Surface the failure as SERVFAIL on BOTH adds and deletes
            # so the caller can fall back / retry.
            #
            # The InMemoryDNSStore returns False on
            # ``delete_txt_record`` for "no record matched" (a benign
            # no-op), but the SqliteMailboxStore + FanoutWriter return
            # False only on real failures — the conservative choice
            # is SERVFAIL across the board and let the writer
            # implementation distinguish if needed.
            if not ok:
                log.info(
                    "writer.%s returned False for %s — answering "
                    "SERVFAIL so the client can retry",
                    "publish_txt_record" if op == "add" else "delete_txt_record",
                    owner,
                )
                response.set_rcode(dns.rcode.SERVFAIL)
                return response

        # NOERROR; an UPDATE response carries no answer/authority/etc.
        return response

    def _apply_wall_ops(
        self,
        response: dns.message.Message,
        ops: List[Tuple[str, str, Optional[str], int]],
        zone_text: str,
        key_name,
    ) -> dns.message.Message:
        """Validate every wall op in the packet, then apply them all.

        The author is the TSIG key's subject: a post must name that user,
        carry the key's registered signing key, sit at that user's own wall
        name in this zone, and pass the node's wall policy. One refusal
        refuses the whole packet and nothing is written.
        """
        store = self.server.wall_store
        keystore = getattr(self.server, "tsig_keystore", None)
        if keystore is None or key_name is None:
            response.set_rcode(dns.rcode.REFUSED)
            return response
        try:
            key = keystore.get(key_name.to_text())
        except Exception:
            log.exception("tsig_keystore.get raised during wall UPDATE")
            response.set_rcode(dns.rcode.SERVFAIL)
            return response
        if key is None or not key.is_active():
            response.set_rcode(dns.rcode.REFUSED)
            return response
        subject = (key.subject or "").strip().lower()
        spk_hex = (key.registered_spk or "").strip().lower()
        # The subject host may be the node's HTTP hostname beneath the
        # served zone, so it is not compared with the zone; the key's own
        # scope binds it to its names instead (below).
        username, at, _host = subject.partition("@")
        if not at or not username or not spk_hex:
            response.set_rcode(dns.rcode.REFUSED)
            return response

        policy: WallPolicy = self.server.wall_policy
        own_owner = _normalize_zone(wall_rrset_name(username, zone_text))
        now = int(time.time())
        adds: List[Tuple[WallPost, str]] = []
        deletes: List[str] = []
        deleted_ids: Set[str] = set()
        for op, owner, value, _ttl in ops:
            # Checked against the key itself, not only the authorizer
            # callable, so a permissive authorizer cannot open wall writes
            # outside the key's own names.
            if not key.covers_for_op(owner, op):
                response.set_rcode(dns.rcode.REFUSED)
                return response
            if _normalize_zone(owner) != own_owner or value is None:
                # Someone else's wall, or a delete of the whole name.
                response.set_rcode(dns.rcode.REFUSED)
                return response
            if op == "delete":
                deletes.append(value)
                gone = WallPost.parse_and_verify(value)
                if gone is not None:
                    deleted_ids.add(gone.post_id_hex)
                continue
            post = WallPost.parse_and_verify(value)
            if (
                post is None
                or not zone_text
                or USERNAME_RE.fullmatch(post.username) is None
                or post.ed25519_spk.hex() != spk_hex
                or post.username != username
                or post.zone != zone_text
                or _normalize_zone(owner)
                != _normalize_zone(wall_rrset_name(post.username, zone_text))
                or post.ts > now + WALL_CLOCK_SKEW_SECONDS
                or post.ts < now - policy.max_age_seconds
                or text_problem(post.text, policy.max_chars) is not None
            ):
                response.set_rcode(dns.rcode.REFUSED)
                return response
            adds.append((post, value))

        if any(post.post_id_hex in deleted_ids for post, _ in adds):
            # A delete and an add of the same post in one packet have no
            # well-defined result; refuse rather than guess the order.
            response.set_rcode(dns.rcode.REFUSED)
            return response
        if adds and not policy.may_post(username):
            response.set_rcode(dns.rcode.REFUSED)
            return response
        # The daily-limit check and every write happen in one store
        # transaction, so parallel packets cannot both pass the check.
        try:
            ok = store.add_local_batch(
                username,
                zone_text,
                adds,
                now,
                daily_limit=policy.daily_limit,
                deletes=deletes,
            )
        except Exception:
            log.exception("wall_store raised during UPDATE apply; SERVFAIL")
            response.set_rcode(dns.rcode.SERVFAIL)
            return response
        if not ok:
            response.set_rcode(dns.rcode.REFUSED)
        return response


def _recv_exact(sock, n: int) -> Optional[bytes]:
    """Read exactly ``n`` bytes from a stream socket or return None on
    EOF / short read. Caller is responsible for setting the socket
    timeout."""
    chunks: List[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


# Maps the dnspython TSIG-failure exceptions onto the RFC 8945 §4.3
# extended RCODEs that belong in the TSIG error field.
_TSIG_ERROR_CODES: Tuple[Tuple[type, int], ...] = (
    (dns.tsig.PeerBadSignature, dns.rcode.BADSIG),
    (dns.tsig.PeerBadKey, dns.rcode.BADKEY),
    (dns.tsig.PeerBadTime, dns.rcode.BADTIME),
    (dns.tsig.PeerBadTruncation, dns.rcode.BADTRUNC),
    (dns.tsig.BadSignature, dns.rcode.BADSIG),
    (dns.tsig.BadTime, dns.rcode.BADTIME),
    (dns.tsig.BadKey, dns.rcode.BADKEY),
    (dns.message.UnknownTSIGKey, dns.rcode.BADKEY),
)


def _tsig_error_code(exc: BaseException) -> Optional[int]:
    """The TSIG error field value for a verification failure, or None
    when the exception carries no specific TSIG error (a malformed
    TSIG record, where there is nothing trustworthy to echo)."""
    for exc_type, code in _TSIG_ERROR_CODES:
        if isinstance(exc, exc_type):
            return code
    return None


def _tsig_error_response(data: bytes, exc: BaseException) -> Optional[bytes]:
    """Build the RFC 8945 §5.3.2 reply to an UPDATE whose TSIG did not
    verify: RCODE NOTAUTH plus an *unsigned* TSIG RR (empty MAC) whose
    error field names the reason — BADKEY when we don't hold the key,
    BADSIG when we do and the signature didn't match.

    Returns ``None`` when no such reply can be built, leaving the
    caller on its bare-header NOTAUTH stub.

    Why this exists: the stub alone carries no TSIG at all, and §5.4.1
    obliges a response to a signed request to be authenticated. A
    requester therefore cannot tell "your key is wrong" from a
    tampered or truncated answer, so it has to treat the rejection as
    a transport fault. dnspython ≥ 2.9.0 enforces this on the receive
    side and raises ``FormError("response requires a TSIG but does not
    have one")``, which masked an auth failure as a parse failure;
    2.8.0 was permissive enough to hide it, the same way it hid the
    §5.4.1 gap on the authenticated path until a strict client arrived.

    The MAC is empty rather than computed. In the BADKEY case there is
    no secret to sign with, and §5.3.2 specifies an empty MAC for both
    codes so that one code path covers them. A verifier reads the error
    field before it compares MACs (RFC 8945 §5.2), so an empty MAC is
    what it expects here, not a signature it will reject.

    The request is re-parsed with ``keyring=False`` — TSIG processing
    disabled — purely to recover the key name and algorithm to echo
    back. NOTHING else from that parse is trusted or acted on: the
    message failed authentication, and this function only ever returns
    a rejection. Echoing an unverified key name leaks nothing, as it
    arrived in the clear in the request.
    """
    error_code = _tsig_error_code(exc)
    if error_code is None:
        return None
    try:
        unverified = dns.message.from_wire(data, keyring=False)
        if not unverified.had_tsig or unverified.keyname is None:
            return None
        response = dns.message.make_response(unverified)
        response.set_rcode(dns.rcode.NOTAUTH)
        tsig_rdata = dns.rdtypes.ANY.TSIG.TSIG(
            dns.rdataclass.ANY,
            dns.rdatatype.TSIG,
            algorithm=unverified.tsig[0].algorithm,
            time_signed=int(time.time()),
            fudge=300,
            mac=b"",
            original_id=unverified.id,
            error=error_code,
            other=b"",
        )
        # The TSIG RR goes in the message's TSIG slot, not in
        # ``additional``. ``to_wire`` writes the OPT after every
        # additional RRset and the TSIG slot after the OPT, and RFC 8945
        # §5.1 requires the TSIG to be the last record. Appended to
        # ``additional``, it came out ahead of the echoed OPT whenever
        # the request used EDNS, and hickory-dns refused the whole reply
        # ("record after TSIG or SIG(0)"). ``want_tsig_sign = False``
        # writes it as given: ``use_tsig`` would try to sign, which
        # needs a secret we may not hold and a MAC we must not send.
        response.tsig = dns.rrset.from_rdata(unverified.keyname, 0, tsig_rdata)
        response.want_tsig_sign = False
        return response.to_wire()
    except Exception:
        log.debug("could not build a TSIG error response", exc_info=True)
        return None


def _process_dns_query(
    handler, data: bytes, client_ip: str, *, transport: str = "udp"
) -> Optional[bytes]:
    """Shared core for the UDP and TCP handlers.

    Validates rate limit, parses the wire (with TSIG verification when
    a keyring is configured), routes to the appropriate response
    builder, increments the metrics counter, and returns the
    wire-format response bytes. Returns ``None`` when the request
    should be silently dropped (rate-limited, malformed past the
    point where we can build a stub response, etc.). Callers are
    responsible for transport-specific framing — UDP sends the bytes
    directly; TCP prefixes them with a 2-byte length.

    ``transport`` distinguishes UDP from TCP. UDP responses that
    exceed the requester's advertised payload size are truncated to
    a header-only stub with the ``TC`` (truncation) flag set —
    standard DNS signaling that tells RFC-compliant resolvers to
    retry the query over TCP. Without this signal, recursors with
    DNSSEC-validation or strict-RFC behavior (Google 8.8.8.8,
    Level3) just see an oversized UDP datagram and return empty to
    their caller, defeating the whole point of having a TCP
    listener. TCP responses are never truncated — by spec, TCP
    framing already supports up to 65535 bytes.

    ``handler`` is whichever request handler is calling us. Both
    handlers expose a compatible ``self.server`` (configured by
    ``_ThreadingUDPServer`` / ``_ThreadingTCPServer``) and the same
    ``_build_response`` / ``_build_update_response`` methods, so the
    same function works for either transport.
    """
    server = handler.server
    # Each transport carries its OWN TokenBucketLimiter (both
    # initialized from the same RateLimit config by default). Per-IP
    # state is therefore independent across UDP and TCP:
    #
    #   - UDP→TC=1→TCP retry: client spends 1 UDP token AND 1 TCP
    #     token, both starting full. Even at burst=1 the retry
    #     succeeds because it draws from the TCP bucket, not the
    #     already-drained UDP bucket. Codex round-2 P2 fix.
    #
    #   - Direct TCP-only flood: drawn from the TCP bucket, which
    #     enforces the same rate the operator configured. Codex
    #     round-3 P1 fix — "skip the limiter for all TCP" let
    #     attackers bypass the throttle by switching transports.
    limiter = server.rate_limiter
    if limiter is not None and not limiter.allow(client_ip):
        REGISTRY.counter(
            "dmp_dns_queries_total",
            "DMP DNS queries by outcome",
            labels={"outcome": "rate_limited"},
        )
        return None

    # Pass the keyring into ``from_wire`` so any TSIG signature on
    # the incoming message is verified at parse time. dnspython has
    # two parallel TSIG-error hierarchies and we have to catch both:
    #
    #   - ``dns.tsig.PeerError`` family (PeerBadSignature, PeerBadKey,
    #     PeerBadTime, PeerBadTruncation) — typically raised when WE
    #     are validating a response we received. Subclasses of PeerError.
    #   - ``dns.tsig.BadSignature`` / ``BadTime`` / ``BadKey`` — direct
    #     subclasses of ``DNSException`` (NOT PeerError). Raised when
    #     verifying an incoming UPDATE's TSIG against a known keyring
    #     key whose secret doesn't match. Catching only ``PeerError``
    #     misses these and the request falls into the generic
    #     "unparseable" branch which returns ``None``: the requester
    #     gets a 0-byte UDP datagram (dnspython surfaces it as
    #     ``ShortHeader``) with no clue it was an auth failure.
    #   - ``dns.message.UnknownTSIGKey`` — key name not in keyring.
    #   - ``dns.message.BadTSIG`` — malformed TSIG record.
    #
    # All of these map to NOTAUTH: we authenticated the requester and
    # don't (or can't) trust them.
    #
    # When a keystore is wired in, build a fresh keyring per packet
    # so newly-minted keys authorize without restarting the server.
    keystore = server.tsig_keystore
    if keystore is not None:
        keyring = keystore.build_keyring()
    else:
        keyring = server.tsig_keyring
    try:
        query = dns.message.from_wire(data, keyring=keyring)
    except (
        dns.tsig.PeerError,
        dns.tsig.BadSignature,
        dns.tsig.BadTime,
        dns.tsig.BadKey,
        dns.message.UnknownTSIGKey,
        dns.message.BadTSIG,
    ) as e:
        log.debug("TSIG verification failed: %s", e)
        REGISTRY.counter(
            "dmp_dns_queries_total",
            labels={"outcome": "tsig_failed"},
        )
        tsig_error_reply = _tsig_error_response(data, e)
        if tsig_error_reply is not None:
            return tsig_error_reply
        try:
            return _DMPRequestHandler._stub_response(data, dns.rcode.NOTAUTH)
        except Exception:
            return None
    except dns.exception.DNSException as e:
        log.debug("unparseable DNS packet: %s", e)
        REGISTRY.counter(
            "dmp_dns_queries_total",
            labels={"outcome": "malformed"},
        )
        return None

    try:
        if query.opcode() == dns.opcode.UPDATE:
            response = handler._build_update_response(query)
        else:
            response = handler._build_response(query)
    except Exception:
        log.exception("error building DNS response")
        response = dns.message.make_response(query)
        response.set_rcode(dns.rcode.SERVFAIL)

    # RFC 8945 §5.4.1: a response to a TSIG-signed request MUST itself be
    # TSIG-signed. dnspython's ``make_response`` does not auto-inherit the
    # request's TSIG, so we apply it here. Strict clients (hickory-dns,
    # BIND nsupdate with -y) reject unsigned responses with
    # ``missing tsig from response that must be authenticated``; only
    # dnspython on the receive side is permissive enough to tolerate the
    # omission, which is why this latent server bug only surfaced once
    # the Rust port shipped. Applies to every response that came out of
    # an authenticated request — including FORMERR/NOTAUTH/NOTZONE/
    # REFUSED/SERVFAIL from the build path, which are still answers to
    # an authenticated peer and therefore in scope for §5.4.1.
    if getattr(query, "had_tsig", False) and query.keyname is not None:
        # ``query.tsig`` is the TSIG RRset; the rdata (carrying the
        # algorithm Name) is at index 0. Single-RR by construction —
        # dnspython rejects multi-RR TSIG sets at parse time.
        algorithm = query.tsig[0].algorithm
        response.use_tsig(
            keyring=keyring,
            keyname=query.keyname,
            algorithm=algorithm,
        )
        # MAC chaining per RFC 8945 §5.4.2: the response MAC includes
        # the request's MAC as a prefix, binding the pair so an
        # in-flight rcode swap can't go undetected.
        response.request_mac = query.mac

    rcode_name = dns.rcode.to_text(response.rcode())
    REGISTRY.counter(
        "dmp_dns_queries_total",
        "DMP DNS queries by outcome",
        labels={"outcome": rcode_name.lower()},
    )
    return _serialize_response(response, query, transport)


def _serialize_response(
    response: dns.message.Message, query: dns.message.Message, transport: str
) -> bytes:
    """Wire-serialize ``response`` with transport-aware truncation.

    UDP: cap at the requester's advertised payload size (EDNS0 OPT
    record's UDP buffer, or the RFC 1035 default of 512 bytes if no
    OPT was present). If the full response wouldn't fit, replace it
    with a header-only stub carrying ``TC=1`` so the requester knows
    to retry over TCP.

    TCP: no cap. DNS-over-TCP framing supports messages up to
    65535 bytes per RFC 1035 §4.2.2.
    """
    if transport == "tcp":
        # TCP wire format caps at 65535 bytes per RFC 1035 §4.2.2.
        # If a single RRset somehow serializes past that (would
        # take, e.g., ~250 verified peer wires under the operator's
        # 256-values-per-name cap), fall back to SERVFAIL rather
        # than dropping the connection. SERVFAIL surfaces the
        # problem to the operator's logs / metrics; a silent close
        # would just look like a network glitch to the requester.
        # The limit has to be named: without one, dnspython takes the
        # UDP buffer size from the query's EDNS record, if it has one.
        try:
            return response.to_wire(max_size=65535)
        except dns.exception.TooBig:
            log.exception(
                "TCP response for %s exceeds 65535 bytes; returning SERVFAIL. "
                "Operator should reduce per-name RRset size.",
                query.question[0].name if query.question else "?",
            )
            servfail = dns.message.make_response(query)
            servfail.set_rcode(dns.rcode.SERVFAIL)
            return servfail.to_wire(max_size=65535)

    # UDP. EDNS0 advertised buffer size, with sensible fallbacks.
    udp_size = getattr(query, "payload", None)
    if not isinstance(udp_size, int) or udp_size <= 0:
        # No EDNS0 OPT record → RFC 1035 hard limit of 512.
        udp_size = 512
    try:
        return response.to_wire(max_size=udp_size)
    except dns.exception.TooBig:
        truncated = dns.message.make_response(query)
        truncated.flags |= dns.flags.TC
        # Don't echo any answer / authority / additional — by spec
        # the resolver should retry over TCP and ignore everything
        # except the header.
        return truncated.to_wire()


class _DMPTCPRequestHandler(socketserver.BaseRequestHandler):
    """Handles one DNS-over-TCP query per connection.

    DNS over TCP (RFC 1035 §4.2.2 + RFC 7766) frames every message
    with a 2-byte big-endian length prefix. We support the simplest
    one-query-per-connection path: read the length prefix, read the
    message body, route through ``_process_dns_query``, write back
    the length-prefixed response, close.

    RFC 7766 also allows pipelining multiple queries on a single
    connection; we don't implement that — recursive resolvers fall
    back to TCP only when UDP truncates, and in that fallback path
    they typically issue one query per connection. Pipelining is a
    pure-throughput optimization for the high-traffic case and not
    on the critical path for correctness.
    """

    server: "_ThreadingTCPServer"  # set by socketserver

    # Reuse the same response-building logic the UDP handler has.
    # The build methods only read from ``self.server.*``, which both
    # ``_ThreadingUDPServer`` and ``_ThreadingTCPServer`` expose with
    # the same attribute names. Aliasing at class level binds them
    # like normal methods when called on an instance.
    _build_response = _DMPRequestHandler._build_response
    _build_update_response = _DMPRequestHandler._build_update_response
    _wall_txt_values = _DMPRequestHandler._wall_txt_values
    _apply_wall_ops = _DMPRequestHandler._apply_wall_ops
    # Helpers transitively called from ``_build_response`` —
    # ``_build_apex_soa_rrset`` for positive-answer SOA assembly and
    # ``_attach_negative_authority`` for NXDOMAIN / NoData responses.
    # Without these aliases, a TCP-fallback query (e.g. a TSIG UPDATE
    # too large for UDP) crashes with AttributeError mid-response.
    _attach_negative_authority = _DMPRequestHandler._attach_negative_authority
    _build_apex_soa_rrset = _DMPRequestHandler._build_apex_soa_rrset

    # Bound the per-connection read so a slow / hostile client can't
    # tie up a worker thread waiting for bytes that never come.
    _CONNECTION_READ_TIMEOUT_S = 5.0
    # Cap the message length we'll accept. RFC 1035 says DNS messages
    # are at most 65535 bytes anyway; this is just defense in depth.
    _MAX_MESSAGE_BYTES = 65535

    def handle(self) -> None:
        try:
            self.request.settimeout(self._CONNECTION_READ_TIMEOUT_S)
        except Exception:
            pass
        client_ip = self.client_address[0]

        try:
            length_prefix = _recv_exact(self.request, 2)
        except (TimeoutError, ConnectionError, OSError):
            return
        if length_prefix is None or len(length_prefix) < 2:
            return
        length = int.from_bytes(length_prefix, "big")
        if length == 0 or length > self._MAX_MESSAGE_BYTES:
            return

        try:
            data = _recv_exact(self.request, length)
        except (TimeoutError, ConnectionError, OSError):
            return
        if data is None or len(data) != length:
            return

        # ONLY now — after we have the full message body in hand —
        # acquire the global concurrency permit. Idle / slow-loris
        # connections that never sent a complete message cost a
        # blocked recv thread but no permit, so they can't starve
        # the UDP listener (codex round-4 P1).
        if not self.server._semaphore.acquire(blocking=False):
            return
        try:
            response_bytes = _process_dns_query(self, data, client_ip, transport="tcp")
            if response_bytes is None:
                return
            try:
                self.request.sendall(
                    len(response_bytes).to_bytes(2, "big") + response_bytes
                )
            except (ConnectionError, OSError):
                return
        finally:
            self.server._semaphore.release()


class _ThreadingUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    """Per-packet threaded UDP server with a bounded worker semaphore.

    Same rationale as the HTTP server: a raw `ThreadingMixIn` makes a
    thread per packet. A UDP flood (amplified off this server or just
    ordinary spam) would pre-create threads before the rate limiter
    runs. The semaphore caps concurrent handler threads; when saturated
    we drop the packet. On UDP there's no connection to close, so
    "drop" just means we don't spawn a handler.
    """

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address,
        handler_cls,
        reader,
        ttl,
        rate_limiter,
        max_concurrency,
        *,
        writer=None,
        tsig_keyring=None,
        tsig_keystore=None,
        allowed_zones=None,
        update_authorizer=None,
        claim_publish_enabled=False,
        receiver_claim_publish_enabled=False,
        claim_max_ttl=DEFAULT_CLAIM_MAX_TTL,
        claim_rate_limiter=None,
        update_max_ttl=DEFAULT_UPDATE_MAX_TTL,
        update_max_value_bytes=DEFAULT_UPDATE_MAX_VALUE_BYTES,
        update_max_values_per_name=DEFAULT_UPDATE_MAX_VALUES_PER_NAME,
        apex_zone=None,
        apex_a=None,
        apex_aaaa=None,
        apex_ns=None,
        apex_soa_rname=None,
        wall_store=None,
        wall_policy=None,
        wall_ttl=DEFAULT_WALL_TTL,
        semaphore=None,
    ):
        super().__init__(server_address, handler_cls)
        self.reader = reader
        self.ttl = ttl
        self.rate_limiter = rate_limiter
        self.max_concurrency = max_concurrency
        self.writer = writer
        self.tsig_keyring = tsig_keyring
        self.tsig_keystore = tsig_keystore
        self.allowed_zones = allowed_zones or ()
        self.update_authorizer = update_authorizer
        self.claim_publish_enabled = bool(claim_publish_enabled)
        self.receiver_claim_publish_enabled = bool(receiver_claim_publish_enabled)
        self.claim_max_ttl = int(claim_max_ttl)
        self.claim_rate_limiter = claim_rate_limiter
        self.update_max_ttl = int(update_max_ttl)
        self.update_max_value_bytes = int(update_max_value_bytes)
        self.update_max_values_per_name = int(update_max_values_per_name)
        # Apex A/AAAA/NS/SOA records — see
        # ``_DMPRequestHandler._build_response`` for the full
        # rationale. Operator-configured via ``DMP_DNS_APEX_A``,
        # ``DMP_DNS_APEX_AAAA``, ``DMP_DNS_APEX_NS``,
        # ``DMP_DNS_APEX_SOA_RNAME``.
        self.apex_zone = apex_zone or None
        self.apex_a = apex_a or None
        self.apex_aaaa = apex_aaaa or None
        self.apex_ns = apex_ns or None
        self.apex_soa_rname = apex_soa_rname or None
        # Public wall: posts live in their own store, never the writer.
        self.wall_store = wall_store
        self.wall_policy = wall_policy
        self.wall_ttl = int(wall_ttl)
        # ``semaphore`` lets the caller (DMPDnsServer) hand in a
        # shared bounded-worker budget so UDP + TCP listeners enforce
        # ONE global cap of ``max_concurrency`` handler threads
        # rather than one cap per transport (codex round-2 P2 — a
        # node configured for max=128 was effectively running ~256
        # threads under mixed UDP+TCP load).
        self._semaphore = semaphore or threading.Semaphore(max_concurrency)

    def process_request(self, request, client_address):
        if not self._semaphore.acquire(blocking=False):
            return
        t = threading.Thread(
            target=self._handle_with_release,
            args=(request, client_address),
            name="dmp-dns-handler",
            daemon=self.daemon_threads,
        )
        t.start()

    def _handle_with_release(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._semaphore.release()


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """Per-connection threaded TCP server.

    DNS over TCP exists primarily as the fallback path when a UDP
    response would exceed the negotiated buffer (TC=1 → retry over
    TCP). Recursive resolvers expect this to work; without it,
    large RRsets like ``_dnsmesh-seen.<zone>`` can't propagate
    through any RFC-strict resolver.

    Mirror of ``_ThreadingUDPServer`` so callers can reuse the same
    state attributes (``reader``, ``rate_limiter``, ``tsig_*``,
    ``allowed_zones``, ``writer``, claim/update caps). The handler
    classes read these attributes off ``self.server.*``, transport-
    agnostic.

    Concurrency budgeting: connection accept itself does NOT take a
    semaphore permit, otherwise an attacker could open
    ``max_concurrency`` idle TCP connections and starve the UDP
    listener for the read-timeout window (codex round-3 P1). The
    handler acquires the permit AFTER reading the message body and
    releases it after sending the response — so the budget caps
    "in-flight handler work" rather than "open sockets". Idle /
    slow-loris connections occupy a thread blocked in ``recv()``
    but not a permit, and the per-connection 5-second read timeout
    bounds how long that costs.
    """

    allow_reuse_address = True
    daemon_threads = True
    # Override Python's stdlib default of 5 — too small for the
    # "many recursive resolvers retrying the same truncated UDP
    # answer over TCP within milliseconds" burst that this listener
    # exists to handle. SOMAXCONN-aligned 128 gives the kernel
    # plenty of room to queue completed handshakes while
    # ``process_request`` runs (codex round-6 P2).
    request_queue_size = 128

    def __init__(
        self,
        server_address,
        handler_cls,
        reader,
        ttl,
        rate_limiter,
        max_concurrency,
        *,
        writer=None,
        tsig_keyring=None,
        tsig_keystore=None,
        allowed_zones=None,
        update_authorizer=None,
        claim_publish_enabled=False,
        receiver_claim_publish_enabled=False,
        claim_max_ttl=DEFAULT_CLAIM_MAX_TTL,
        claim_rate_limiter=None,
        update_max_ttl=DEFAULT_UPDATE_MAX_TTL,
        update_max_value_bytes=DEFAULT_UPDATE_MAX_VALUE_BYTES,
        update_max_values_per_name=DEFAULT_UPDATE_MAX_VALUES_PER_NAME,
        apex_zone=None,
        apex_a=None,
        apex_aaaa=None,
        apex_ns=None,
        apex_soa_rname=None,
        wall_store=None,
        wall_policy=None,
        wall_ttl=DEFAULT_WALL_TTL,
        semaphore=None,
    ):
        super().__init__(server_address, handler_cls)
        self.reader = reader
        self.ttl = ttl
        self.rate_limiter = rate_limiter
        self.max_concurrency = max_concurrency
        self.writer = writer
        self.tsig_keyring = tsig_keyring
        self.tsig_keystore = tsig_keystore
        self.allowed_zones = allowed_zones or ()
        self.update_authorizer = update_authorizer
        self.claim_publish_enabled = bool(claim_publish_enabled)
        self.receiver_claim_publish_enabled = bool(receiver_claim_publish_enabled)
        self.claim_max_ttl = int(claim_max_ttl)
        self.claim_rate_limiter = claim_rate_limiter
        self.update_max_ttl = int(update_max_ttl)
        self.update_max_value_bytes = int(update_max_value_bytes)
        self.update_max_values_per_name = int(update_max_values_per_name)
        # Apex A/AAAA/NS/SOA — see _ThreadingUDPServer for rationale.
        # TCP listener exposes the same fields so strict resolvers
        # using the TCP path see identical authoritative apex records.
        self.apex_zone = apex_zone or None
        self.apex_a = apex_a or None
        self.apex_aaaa = apex_aaaa or None
        self.apex_ns = apex_ns or None
        self.apex_soa_rname = apex_soa_rname or None
        self.wall_store = wall_store
        self.wall_policy = wall_policy
        self.wall_ttl = int(wall_ttl)
        # ``_semaphore`` (work permit, shared with UDP) caps in-flight
        # handler work — query parsing, response building, sendall.
        # Acquired lazily inside the handler AFTER the message body
        # is in hand, so slow-loris connections that never finish
        # their read don't burn permits and starve the UDP listener
        # (codex round-4 P1).
        #
        # ``_accept_semaphore`` (accept slot, TCP-only) caps the
        # number of OPEN TCP connections in any state, including
        # threads still blocked in ``recv()`` waiting for the
        # length prefix. Without this, slow-loris attackers could
        # open unbounded connections and burn the host's thread /
        # memory budget even though they hold zero work permits
        # (codex round-5 P1). Sized at 8× max_concurrency, with a
        # 256 floor — generous enough to absorb a normal "many
        # legitimate clients retrying over TCP after UDP truncate"
        # spike, finite enough that an attacker can't run the host
        # out of RAM.
        self._semaphore = semaphore or threading.Semaphore(max_concurrency)
        accept_cap = max(max_concurrency * 8, 256)
        self._accept_semaphore = threading.Semaphore(accept_cap)

    def process_request(self, request, client_address):
        # Hard cap on concurrently-OPEN TCP connections, regardless
        # of whether they're doing real work yet. If we're at the
        # cap, drop the connection on the floor — the kernel sends
        # RST, the client retries (or, if it's an attacker,
        # eventually gives up).
        if not self._accept_semaphore.acquire(blocking=False):
            try:
                request.close()
            except Exception:
                pass
            return
        t = threading.Thread(
            target=self._handle_with_accept_release,
            args=(request, client_address),
            name="dmp-dns-tcp-handler",
            daemon=self.daemon_threads,
        )
        t.start()

    def _handle_with_accept_release(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._accept_semaphore.release()

    def _handle_with_release(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._semaphore.release()


class DMPDnsServer:
    """DNS server that serves TXT records from a DNSRecordReader.

    Listens on UDP and (by default) TCP at the same port. UDP is the
    primary path for almost all queries; TCP handles the fallback
    when UDP responses are truncated (RFC 1035 §4.2.2 + RFC 7766) —
    notably, large RRsets like ``_dnsmesh-seen.<zone>`` that exceed
    the negotiated UDP buffer. Set ``tcp_enabled=False`` to skip the
    TCP listener (e.g. tests that don't exercise the TCP path).

    Use as a context manager or manage start/stop directly. The
    server runs on background threads so it doesn't block the
    caller.
    """

    def __init__(
        self,
        reader: DNSRecordReader,
        *,
        host: str = "0.0.0.0",
        port: int = 5353,
        ttl: int = DEFAULT_TTL,
        rate_limit: Optional[RateLimit] = None,
        max_concurrency: int = 128,
        writer: Optional[DNSRecordWriter] = None,
        tsig_keyring=None,
        tsig_keystore=None,
        allowed_zones: Optional[Sequence[str]] = None,
        update_authorizer: Optional[UpdateAuthorizer] = None,
        claim_publish_enabled: bool = False,
        receiver_claim_publish_enabled: bool = False,
        claim_max_ttl: int = DEFAULT_CLAIM_MAX_TTL,
        claim_rate_limit: Optional[RateLimit] = None,
        update_max_ttl: int = DEFAULT_UPDATE_MAX_TTL,
        update_max_value_bytes: int = DEFAULT_UPDATE_MAX_VALUE_BYTES,
        update_max_values_per_name: int = DEFAULT_UPDATE_MAX_VALUES_PER_NAME,
        apex_zone: Optional[str] = None,
        apex_a: Optional[str] = None,
        apex_aaaa: Optional[str] = None,
        apex_ns: Optional[str] = None,
        apex_soa_rname: Optional[str] = None,
        wall_store: Optional["WallStore"] = None,
        wall_policy: Optional[WallPolicy] = None,
        wall_ttl: int = DEFAULT_WALL_TTL,
        tcp_enabled: bool = True,
    ):
        """``writer``, a TSIG source, and ``allowed_zones`` together
        switch on RFC 2136 UPDATE handling. With any of them missing
        the server still answers TXT queries but REFUSES updates.

        TSIG sources (mutually exclusive — pass at most one):
          - ``tsig_keyring``: static dict[Name, Key] for tests.
          - ``tsig_keystore``: an object exposing ``build_keyring()`` +
            ``build_authorizer()`` (e.g. :class:`TSIGKeyStore`). The
            handler calls these per UPDATE so newly-minted keys
            authorize without restarting the server.

        ``update_authorizer`` is an optional per-RR gate that overrides
        whatever the keystore returns. Tests pass it directly; in
        production the keystore-built authorizer is preferred.
        """
        self.reader = reader
        self.host = host
        self.port = port
        self.ttl = ttl
        self.rate_limiter = (
            TokenBucketLimiter(rate_limit)
            if rate_limit and rate_limit.enabled
            else None
        )
        # SEPARATE per-transport rate limiter for TCP. Same RateLimit
        # config, independent per-IP token state. UDP→TC=1→TCP retry
        # therefore draws from the (still-full) TCP bucket on the
        # retry leg even when the UDP bucket is drained — the codex
        # round-2 P2 case. Direct TCP-only floods still get throttled
        # by this bucket — the codex round-3 P1 case.
        self.tcp_rate_limiter = (
            TokenBucketLimiter(rate_limit)
            if rate_limit and rate_limit.enabled
            else None
        )
        self.max_concurrency = int(max_concurrency)
        self.writer = writer
        self.tsig_keyring = tsig_keyring
        self.tsig_keystore = tsig_keystore
        self.allowed_zones = tuple(allowed_zones or ())
        self.update_authorizer = update_authorizer
        # M9.2.6 round-9 P2: anonymous claim-record UPDATE writes are
        # gated on this opt-in flag. DMPNode wires it on iff the
        # operator has CAP_CLAIM_PROVIDER enabled (claim_provider_zone
        # non-empty AND DMP_CLAIM_PROVIDER not set to off). A node
        # that wants DNS UPDATE for its own users but does NOT want to
        # accept first-contact claims from arbitrary senders leaves
        # this False and the un-TSIG'd path stays REFUSED.
        self.claim_publish_enabled = bool(claim_publish_enabled)
        # M10 — receiver-zone claim notifications (DMP_RECEIVER_CLAIM_NOTIFICATIONS).
        # Independent of CAP_CLAIM_PROVIDER: a node can serve M10 claims for
        # its own users without taking on the M8.3 first-contact provider
        # role for arbitrary recipients (or vice versa).
        self.receiver_claim_publish_enabled = bool(receiver_claim_publish_enabled)
        self.claim_max_ttl = int(claim_max_ttl)
        # Per-recipient-hash token bucket on un-TSIG'd claim writes
        # (covers both M8.3 and M10 surfaces). Hash12 from the owner
        # name is the bucket key. Disabled rate limit → no throttling.
        self.claim_rate_limiter = (
            TokenBucketLimiter(claim_rate_limit)
            if claim_rate_limit and claim_rate_limit.enabled
            else None
        )
        self.update_max_ttl = int(update_max_ttl)
        self.update_max_value_bytes = int(update_max_value_bytes)
        self.update_max_values_per_name = int(update_max_values_per_name)
        # Apex A/AAAA/NS/SOA. Operators whose parent-zone delegation
        # uses self-glue or any pattern where strict recursors will
        # ask the auth for its own apex records need to set these so
        # Google 8.8.8.8 / Level3 4.2.2.x accept the delegation.
        # Without them strict resolvers mark the zone as a "lame
        # delegation" and NXDOMAIN every name under it.
        #   - apex_a     — IPv4 served at <apex_zone> A
        #   - apex_aaaa  — IPv6 served at <apex_zone> AAAA
        #   - apex_ns    — NS hostname served at <apex_zone> NS, also
        #                  used as MNAME in the SOA RR
        #   - apex_soa_rname — SOA RNAME (operator email-as-DNS-name,
        #                      e.g. "hostmaster.<parent>")
        # SOA is served only when both apex_ns AND apex_soa_rname are
        # configured (the SOA needs both a primary nameserver and a
        # responsible-party email per RFC 1035).
        self.apex_zone = apex_zone or None
        self.apex_a = apex_a or None
        self.apex_aaaa = apex_aaaa or None
        self.apex_ns = apex_ns or None
        self.apex_soa_rname = apex_soa_rname or None
        # Public wall. With ``wall_store`` set, ``wall.id-<hash>.<zone>``
        # and ``_dnsmesh-wall.<zone>`` are answered from it and wall
        # UPDATEs land in it; without it nothing about the server changes.
        if wall_store is not None and wall_policy is None:
            raise ValueError("wall_store needs a wall_policy")
        self.wall_store = wall_store
        self.wall_policy = wall_policy
        self.wall_ttl = int(wall_ttl)
        self.tcp_enabled = bool(tcp_enabled)
        self._server: Optional[_ThreadingUDPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._tcp_server: Optional[_ThreadingTCPServer] = None
        self._tcp_thread: Optional[threading.Thread] = None

    @property
    def server_address(self) -> tuple[str, int]:
        if self._server is None:
            return (self.host, self.port)
        return self._server.server_address  # type: ignore[return-value]

    def _server_kwargs(self) -> dict:
        """Common ``__init__`` kwargs shared by the UDP + TCP server
        constructors. Both reuse the same state attributes that the
        request handlers read off ``self.server.*``."""
        return {
            "writer": self.writer,
            "tsig_keyring": self.tsig_keyring,
            "tsig_keystore": self.tsig_keystore,
            "allowed_zones": self.allowed_zones,
            "update_authorizer": self.update_authorizer,
            "claim_publish_enabled": self.claim_publish_enabled,
            "receiver_claim_publish_enabled": self.receiver_claim_publish_enabled,
            "claim_max_ttl": self.claim_max_ttl,
            "claim_rate_limiter": self.claim_rate_limiter,
            "update_max_ttl": self.update_max_ttl,
            "update_max_value_bytes": self.update_max_value_bytes,
            "update_max_values_per_name": self.update_max_values_per_name,
            "apex_zone": self.apex_zone,
            "apex_a": self.apex_a,
            "apex_aaaa": self.apex_aaaa,
            "apex_ns": self.apex_ns,
            "apex_soa_rname": self.apex_soa_rname,
            "wall_store": self.wall_store,
            "wall_policy": self.wall_policy,
            "wall_ttl": self.wall_ttl,
        }

    def start(self) -> None:
        if self._server is not None:
            return
        # ONE shared concurrency semaphore across UDP + TCP listeners
        # so ``max_concurrency`` is the global handler-thread cap, not
        # a per-transport cap. Without this, configuring max=128 would
        # silently allow ~256 threads under mixed UDP/TCP load.
        shared_semaphore = threading.Semaphore(self.max_concurrency)
        self._server = _ThreadingUDPServer(
            (self.host, self.port),
            _DMPRequestHandler,
            self.reader,
            self.ttl,
            self.rate_limiter,
            self.max_concurrency,
            **self._server_kwargs(),
            semaphore=shared_semaphore,
        )
        # If the caller asked for port 0, pick up the actual bound port.
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="dmp-dns-server",
            daemon=True,
        )
        self._thread.start()

        if self.tcp_enabled:
            # TCP listens on the same host:port. The OS allows UDP +
            # TCP to coexist on the same port — they're separate
            # protocol families. We bind to the resolved port so that
            # if the caller passed port=0 we use whatever UDP picked
            # (otherwise we'd get two random ports).
            #
            # The TCP server gets its OWN rate limiter (separate
            # per-IP buckets from the UDP server's). See the
            # tcp_rate_limiter field for the rationale.
            try:
                self._tcp_server = _ThreadingTCPServer(
                    (self.host, self.port),
                    _DMPTCPRequestHandler,
                    self.reader,
                    self.ttl,
                    self.tcp_rate_limiter,
                    self.max_concurrency,
                    **self._server_kwargs(),
                    semaphore=shared_semaphore,
                )
            except OSError as exc:
                # TCP bind failure is non-fatal — UDP keeps running.
                # Operators with TCP 53 explicitly blocked at a lower
                # layer (kernel, container, firewall doing in-kernel
                # filtering) shouldn't have the whole node fail to
                # start. Log and continue.
                log.warning(
                    "DMP DNS TCP listener failed to bind on %s:%d (%s); "
                    "continuing with UDP only. Recursive resolvers that "
                    "fall back to TCP for large RRsets will get empty "
                    "answers.",
                    self.host,
                    self.port,
                    exc,
                )
                self._tcp_server = None
            else:
                self._tcp_thread = threading.Thread(
                    target=self._tcp_server.serve_forever,
                    name="dmp-dns-tcp-server",
                    daemon=True,
                )
                self._tcp_thread.start()

        listening = "udp+tcp" if self._tcp_server is not None else "udp"
        log.info(
            "DMP DNS server listening on %s:%d/%s", self.host, self.port, listening
        )

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._server = None
        self._thread = None
        if self._tcp_server is not None:
            self._tcp_server.shutdown()
            self._tcp_server.server_close()
            if self._tcp_thread is not None:
                self._tcp_thread.join(timeout=5)
            self._tcp_server = None
            self._tcp_thread = None

    def __enter__(self) -> "DMPDnsServer":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
