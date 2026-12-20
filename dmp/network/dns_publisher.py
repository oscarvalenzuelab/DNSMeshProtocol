"""
DNS Publisher backends for writing TXT records to authoritative DNS.

Backends:
1. DNSUpdatePublisher    - RFC 2136 DNS UPDATE (BIND9, PowerDNS)
2. CloudflarePublisher   - Cloudflare API
3. Route53Publisher      - AWS Route53
4. LocalDNSPublisher     - local dnsmasq / BIND config file
5. MultiProviderPublisher - fan-out to multiple backends for redundancy

All inherit from dmp.network.base.DNSRecordWriter. publish_txt_record and
delete_txt_record take fully-qualified domain names. Backends that need the
TXT value for deletion (Route53) use it when provided; others ignore it.

Optional third-party deps (requests, boto3) are imported lazily inside the
backends that need them so the core library stays usable without them.
"""

import random
import re
import time
from typing import Optional, List

import dns.update
import dns.query
import dns.tsigkeyring
import dns.rcode

from dmp.network.base import DNSRecordWriter

# Strict DNS-name validator for ``LocalDNSPublisher``: the publisher
# writes the name verbatim into a dnsmasq ``txt-record=NAME,...``
# directive, so anything that breaks the parser is a config-injection
# vector. Labels follow RFC 1035 alphanumeric + hyphen, plus the
# leading-underscore form (RFC 2782 / RFC 8552) DMP uses for
# ``_dnsmesh-claim-...`` records. Each label is 1-63 bytes; the
# total name is ≤253 bytes; trailing dot is tolerated.
_DNS_LABEL_RE = re.compile(r"^_?[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")


def _is_valid_dns_name(name: str) -> bool:
    if not isinstance(name, str) or not name or len(name) > 253:
        return False
    candidate = name[:-1] if name.endswith(".") else name
    if not candidate:
        return False
    for label in candidate.split("."):
        if not _DNS_LABEL_RE.match(label):
            return False
    return True


def _is_safe_txt_value(value: str) -> bool:
    """True iff ``value`` is safe to write inside a quoted dnsmasq
    txt-record string.

    dnsmasq's txt-record syntax has no escape mechanism inside the
    quoted strings, so a literal ``"`` terminates the quote and lets
    arbitrary content escape into a fresh directive on the same line.
    A literal newline / carriage return ends the directive entirely
    and lets the attacker append a whole new rule. Other control
    characters are rejected for safety — a real DMP record value is
    printable ASCII (base64 + ``;``-separated key=val tokens).
    """
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch == '"':
            return False
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            return False
    return True


# Per RFC 1035 a DNS TXT record's RDATA is a sequence of
# <character-string>s, each prefixed by a single length byte, capping
# the per-string payload at 255 bytes. A single value longer than 255
# bytes MUST be emitted as multiple character-strings within the same
# RR — not as a single over-long string (many authoritative servers and
# client libs either reject or truncate that). The M2.1 cluster
# manifest runs up to 1200 bytes post-base64, so every publisher has to
# split before handing the value to its backend.
_TXT_CHUNK_BYTES = 255


def _split_txt_value(value: str, chunk_bytes: int = _TXT_CHUNK_BYTES) -> List[str]:
    """Split a TXT value into <=chunk_bytes byte chunks for multi-string RDATA.

    DNS TXT records can carry multiple character-strings per RR. Each
    character-string has a 1-byte length prefix, so the maximum payload
    per string is 255 bytes. Values under the cap return a single-element
    list; longer values are split on byte boundaries.

    The DMP wire format (``v=dmp1;...`` prefix + base64 body) is
    all-ASCII, so splitting on byte boundaries is safe for any value
    this project publishes today. For non-ASCII values that exceed one
    chunk, a naive byte split can land mid-codepoint and break UTF-8
    decoding — rather than silently corrupt the record or emit
    provider-specific failures, we reject such inputs explicitly so
    the caller can decide (typically: base64-encode first, or use a
    binary publisher path).
    """
    raw = value.encode("utf-8")
    if len(raw) <= chunk_bytes:
        return [value]
    if not value.isascii():
        raise ValueError(
            "multi-string TXT splitting requires ASCII-safe input; "
            f"values exceeding {chunk_bytes} bytes must be ASCII "
            "(base64-encode non-ASCII payloads first)"
        )
    return [
        raw[i : i + chunk_bytes].decode("ascii")
        for i in range(0, len(raw), chunk_bytes)
    ]


class DNSUpdatePublisher(DNSRecordWriter):
    """Publish DNS records via RFC 2136 DNS UPDATE.

    Works with BIND9, PowerDNS, and other RFC 2136 compliant servers.
    """

    def __init__(
        self,
        zone: str,
        nameserver: str,
        keyname: Optional[str] = None,
        secret: Optional[str] = None,
        keyalgorithm: str = "hmac-sha256",
    ):
        self.zone = zone.rstrip(".")
        self.nameserver = nameserver
        self.keyring = None
        if keyname and secret:
            self.keyring = dns.tsigkeyring.from_text({keyname: secret})

    def _relative_name(self, name: str) -> str:
        """Strip the zone suffix from a FQDN to get the relative label."""
        name = name.rstrip(".")
        if name == self.zone:
            return "@"
        if name.endswith("." + self.zone):
            return name[: -(len(self.zone) + 1)]
        return name  # caller passed a relative label already

    def publish_txt_record(self, name: str, value: str, ttl: int = 300) -> bool:
        try:
            update = dns.update.Update(self.zone, keyring=self.keyring)
            rel = self._relative_name(name)
            update.delete(rel, "TXT")
            # A TXT RDATA can carry multiple quoted character-strings
            # within a single RR; dnspython parses space-separated
            # quoted strings as such. Values under 255 bytes come back
            # as a single quoted string (identical to the prior
            # behavior); longer values split across multiple strings.
            chunks = _split_txt_value(value)
            rdata_text = " ".join(f'"{c}"' for c in chunks)
            update.add(rel, ttl, "TXT", rdata_text)
            response = dns.query.tcp(update, self.nameserver, timeout=10)
            return response.rcode() == dns.rcode.NOERROR
        except Exception as e:
            print(f"DNS UPDATE failed: {e}")
            return False

    def delete_txt_record(self, name: str, value: Optional[str] = None) -> bool:
        try:
            update = dns.update.Update(self.zone, keyring=self.keyring)
            update.delete(self._relative_name(name), "TXT")
            response = dns.query.tcp(update, self.nameserver, timeout=10)
            return response.rcode() == dns.rcode.NOERROR
        except Exception as e:
            print(f"DNS DELETE failed: {e}")
            return False


_CF_QUOTED_RE = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"(?:\s+"(?:[^"\\]|\\.)*")*\s*$')
_CF_CHUNK_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _cf_txt_matches(content: str, value: str) -> bool:
    """Whether a Cloudflare TXT record's ``content`` holds ``value``.

    We write ``content`` raw, but a record created through the dashboard
    or a newer API client may hold the quoted form (``"a" "b"``), which
    Cloudflare returns as written. Accept either, so republishing does
    not add a duplicate and delete finds the record.
    """
    if content == value:
        return True
    if _CF_QUOTED_RE.match(content):
        chunks = _CF_CHUNK_RE.findall(content)
        joined = "".join(re.sub(r"\\(.)", r"\1", c) for c in chunks)
        return joined == value
    return False


def _r53_name(name: str) -> str:
    """Route53 returns names lower-cased with a trailing dot."""
    return name.rstrip(".").lower()


class CloudflarePublisher(DNSRecordWriter):
    """Publish DNS records via the Cloudflare API.

    Free tier supports up to 1000 DNS records per zone.

    Cloudflare stores each TXT value at a name as its own record with its
    own id, so append semantics need no merge: publish creates a record
    for its value (or refreshes the one already holding it) and never
    writes over a record holding anything else. Delete with a value
    removes only the records holding that value. Other TXT values at the
    name (site verification, SPF, other users' DMP records) and records
    of other types are never touched. Delete without a value returns
    False, as on Route53, rather than remove records that are not ours.
    """

    # Cloudflare rejects a create that duplicates an existing record.
    _IDENTICAL_RECORD = 81058
    _PAGE_SIZE = 100
    _MAX_PAGES = 50

    def __init__(self, zone_id: str, api_token: str):
        self.zone_id = zone_id
        self.api_token = api_token
        self.base_url = (
            f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
        )
        self.headers = {
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
        }

    def _requests(self):
        import requests

        return requests

    def publish_txt_record(
        self, name: str, value: str, ttl: int = 300, proxied: bool = False
    ) -> bool:
        try:
            ttl = max(60, ttl)  # Cloudflare minimum TTL
            mine = [
                r
                for r in self._list_records(name, "TXT")
                if _cf_txt_matches(r.get("content", ""), value)
            ]
            requests = self._requests()
            if mine:
                record = mine[0]
                if record.get("ttl") == ttl:
                    return True
                # Refresh the TTL of the record that already holds our
                # value. PATCH so nothing else about it changes.
                response = requests.patch(
                    f"{self.base_url}/{record['id']}",
                    headers=self.headers,
                    json={"ttl": ttl},
                )
                return bool(response.json().get("success", False))
            # Cloudflare's v4 API stores ``content`` as a literal string
            # and handles DNS wire-format string splitting internally,
            # up to their ~2048-character content cap. Passing a
            # quoted-chunk form like `"a" "b"` would be stored with
            # the literal quotes and break resolution. Pass raw.
            # Values that exceed Cloudflare's cap will get an API error
            # response (surfaced via `response.json().get("success", False)`)
            # rather than silent corruption.
            payload = {
                "type": "TXT",
                "name": name,
                "content": value,
                "ttl": ttl,
                "proxied": proxied,
            }
            body = requests.post(self.base_url, headers=self.headers, json=payload)
            body = body.json()
            if body.get("success", False):
                return True
            # Another writer created the same value between our list and
            # our create. The value is published, which is what we wanted.
            codes = {e.get("code") for e in body.get("errors") or []}
            return self._IDENTICAL_RECORD in codes
        except Exception as e:
            print(f"Cloudflare API error: {e}")
            return False

    def _list_records(self, name: str, record_type: str) -> List[dict]:
        """Every record of ``record_type`` at ``name``, across all pages.

        Raises if any page fails: a failed list is "could not look", and
        reading it as "nothing there" would lead to a blind write or a
        delete of the wrong record.
        """
        requests = self._requests()
        records: List[dict] = []
        for page in range(1, self._MAX_PAGES + 1):
            result = requests.get(
                self.base_url,
                headers=self.headers,
                params={
                    "name": name,
                    "type": record_type,
                    "page": page,
                    "per_page": self._PAGE_SIZE,
                },
            ).json()
            if not result.get("success"):
                raise RuntimeError(
                    f"listing {record_type} records at {name} failed: "
                    f"{result.get('errors')}"
                )
            records.extend(result.get("result") or [])
            info = result.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return records
        raise RuntimeError(
            f"more than {self._MAX_PAGES} pages of {record_type} at {name}"
        )

    def _find_record(self, name: str, record_type: str):
        try:
            records = self._list_records(name, record_type)
            return records[0] if records else None
        except Exception:
            return None

    def delete_txt_record(self, name: str, value: Optional[str] = None) -> bool:
        try:
            if value is None:
                # A delete by name alone cannot be honoured without
                # touching records that are not ours: the TXT set at a
                # name can hold site verification, SPF or other users'
                # values. Refuse, as Route53 does, so the caller (a
                # whole-RRset delete in a dynamic update answers
                # SERVFAIL) knows nothing was removed and can delete by
                # value instead.
                return False
            records = [
                r
                for r in self._list_records(name, "TXT")
                if _cf_txt_matches(r.get("content", ""), value)
            ]
            ok = True
            for record in records:
                url = f"{self.base_url}/{record['id']}"
                response = self._requests().delete(url, headers=self.headers)
                ok = bool(response.json().get("success", False)) and ok
            return ok
        except Exception as e:
            print(f"Cloudflare delete error: {e}")
            return False


class Route53Publisher(DNSRecordWriter):
    """Publish DNS records via AWS Route53.

    Route53 holds every TXT value at a name in one RRset, and a change
    replaces the whole set. So publish and delete read the current RRset
    and write it back with only our value added or removed, leaving every
    other value (site verification, SPF, other users' DMP records) as it
    was. Records of other types are separate RRsets and are not touched.

    The read and the write are made atomic with a compare-and-swap: the
    change batch DELETEs the RRset exactly as we read it and CREATEs the
    new one. Route53 applies a batch all-or-nothing and rejects a DELETE
    whose TTL or values no longer match, so if another writer changed
    the name in between, nothing is written; we read again and retry, up
    to ``_MAX_ATTEMPTS`` times, then report failure.

    The RRset has a single TTL; a publish sets it to the caller's TTL.

    Route53 DELETE requires the exact record value. If `value` is not provided
    to `delete_txt_record`, the caller gets False.
    """

    _MAX_ATTEMPTS = 5
    _BACKOFF_SECONDS = 0.1
    # Route53 answers InvalidChangeBatch both for "the RRset changed
    # since you read it" and for batches that can never succeed
    # (duplicate value, malformed value, size limits). Only these
    # messages mean the former and are worth a fresh read and retry.
    _CONFLICT_MESSAGES = (
        "do not match the current values",
        "but it already exists",
        "but it was not found",
    )

    def __init__(self, hosted_zone_id: str, aws_access_key: str, aws_secret_key: str):
        import boto3

        self.hosted_zone_id = hosted_zone_id
        self.client = boto3.client(
            "route53",
            aws_access_key_id=aws_access_key,
            aws_secret_access_key=aws_secret_key,
        )
        self._sleep = time.sleep

    @staticmethod
    def _wire(value: str) -> str:
        # Route53 represents multi-string TXT RDATA as a single
        # ``Value`` field containing space-separated quoted chunks:
        #     "chunk1" "chunk2" "chunk3"
        # Each quoted chunk must be <= 255 bytes (the RFC 1035 TXT
        # character-string cap). Values at or below the cap round-
        # trip as a single quoted string.
        return " ".join(f'"{c}"' for c in _split_txt_value(value))

    def _read_txt(self, name: str) -> Optional[dict]:
        """The TXT RRset at ``name`` as Route53 holds it, or None.

        Route53 lists from the start name onwards, so the first set
        returned may belong to a different name or type.
        """
        response = self.client.list_resource_record_sets(
            HostedZoneId=self.hosted_zone_id,
            StartRecordName=name,
            StartRecordType="TXT",
            MaxItems="1",
        )
        for rrset in response.get("ResourceRecordSets", []):
            if (
                rrset.get("Type") == "TXT"
                and _r53_name(rrset.get("Name", "")) == _r53_name(name)
                and "SetIdentifier" not in rrset
            ):
                return rrset
        return None

    def _swap(
        self, name: str, current: Optional[dict], values: List[str], ttl: int
    ) -> bool:
        """Replace ``current`` with ``values`` atomically.

        Returns False if Route53 rejected the batch because the RRset no
        longer matches ``current``; raises on any other error, including
        an InvalidChangeBatch that a retry cannot fix.
        """
        changes = []
        if current is not None:
            changes.append(
                {
                    "Action": "DELETE",
                    "ResourceRecordSet": {
                        "Name": current["Name"],
                        "Type": "TXT",
                        "TTL": current["TTL"],
                        "ResourceRecords": current["ResourceRecords"],
                    },
                }
            )
        if values:
            changes.append(
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": name,
                        "Type": "TXT",
                        "TTL": ttl,
                        "ResourceRecords": [{"Value": v} for v in values],
                    },
                }
            )
        if not changes:
            return True
        try:
            response = self.client.change_resource_record_sets(
                HostedZoneId=self.hosted_zone_id,
                ChangeBatch={"Changes": changes},
            )
        except Exception as e:
            error = (getattr(e, "response", None) or {}).get("Error", {})
            message = str(error.get("Message", ""))
            if error.get("Code") == "InvalidChangeBatch" and any(
                m in message for m in self._CONFLICT_MESSAGES
            ):
                return False
            raise
        if response["ResponseMetadata"]["HTTPStatusCode"] != 200:
            raise RuntimeError(f"Route53 returned {response['ResponseMetadata']}")
        return True

    def _edit(self, name: str, edit, ttl: Optional[int]) -> bool:
        """Read-modify-write the TXT RRset at ``name`` with retries.

        ``edit`` maps the current list of values to the new list, or to
        None when no change is needed.
        """
        for attempt in range(self._MAX_ATTEMPTS):
            if attempt:
                # Jittered backoff so two writers racing on one name
                # do not collide again on the next round.
                self._sleep(self._BACKOFF_SECONDS * attempt * (0.5 + random.random()))
            current = self._read_txt(name)
            values = [r["Value"] for r in (current or {}).get("ResourceRecords", [])]
            new_values = edit(values)
            if new_values is None:
                return True
            new_ttl = ttl if ttl is not None else (current or {}).get("TTL", 300)
            if self._swap(name, current, new_values, new_ttl):
                return True
        print(f"Route53: {name} kept changing under us; gave up")
        return False

    def publish_txt_record(self, name: str, value: str, ttl: int = 300) -> bool:
        try:
            wire = self._wire(value)

            def add(values: List[str]) -> Optional[List[str]]:
                if wire in values:
                    return None
                return values + [wire]

            # An existing value with a different TTL is left as it is:
            # refreshing it would rewrite the whole RRset for nothing.
            return self._edit(name, add, ttl)
        except Exception as e:
            print(f"Route53 error: {e}")
            return False

    def delete_txt_record(self, name: str, value: Optional[str] = None) -> bool:
        if value is None:
            # Route53 delete requires the exact record value
            return False
        try:
            # Must match the exact wire form we wrote — multi-string
            # quoted chunks for long values, single quoted string for
            # short ones. See publish_txt_record.
            wire = self._wire(value)

            def remove(values: List[str]) -> Optional[List[str]]:
                if wire not in values:
                    return None
                return [v for v in values if v != wire]

            return self._edit(name, remove, None)
        except Exception as e:
            print(f"Route53 delete error: {e}")
            return False


class LocalDNSPublisher(DNSRecordWriter):
    """Publish DNS records to a local DNS server (dnsmasq).

    Useful for testing and private networks. Writes a dnsmasq config file and
    reloads the service via `systemctl reload dnsmasq`.
    """

    def __init__(self, config_file: str = "/etc/dnsmasq.d/dmp.conf"):
        self.config_file = config_file
        self.records: dict = {}

    def _write_and_reload(self) -> bool:
        try:
            with open(self.config_file, "w") as f:
                for d, v in self.records.items():
                    # dnsmasq's ``txt-record=name,str1,str2,...``
                    # directive takes a comma-separated list of
                    # character-strings, each of which becomes one TXT
                    # character-string on the wire. Split long values
                    # so dnsmasq emits a valid multi-string TXT RR
                    # instead of rejecting / truncating at the 255-byte
                    # cap.
                    chunks = _split_txt_value(v)
                    quoted = ",".join(f'"{c}"' for c in chunks)
                    f.write(f"txt-record={d},{quoted}\n")
            import subprocess

            subprocess.run(["sudo", "systemctl", "reload", "dnsmasq"], check=False)
            return True
        except Exception as e:
            print(f"Local DNS error: {e}")
            return False

    def publish_txt_record(self, name: str, value: str, ttl: int = 300) -> bool:
        # Validate BEFORE storing. The dnsmasq config file is
        # rewritten from ``self.records`` on every publish/delete,
        # so a single bad name or value would persist across calls
        # and re-inject every reload. Multi-tenant deployments that
        # let an authenticated user POST arbitrary values otherwise
        # turn this writer into a config-injection sink.
        if not _is_valid_dns_name(name):
            return False
        if not _is_safe_txt_value(value):
            return False
        self.records[name] = value
        return self._write_and_reload()

    def delete_txt_record(self, name: str, value: Optional[str] = None) -> bool:
        if not _is_valid_dns_name(name):
            return False
        if name not in self.records:
            return False
        del self.records[name]
        return self._write_and_reload()


class MultiProviderPublisher(DNSRecordWriter):
    """Publish to multiple backends for redundancy. Succeeds if any backend does."""

    def __init__(self) -> None:
        self.providers: List[DNSRecordWriter] = []

    def add_provider(self, provider: DNSRecordWriter) -> None:
        self.providers.append(provider)

    def publish_txt_record(self, name: str, value: str, ttl: int = 300) -> bool:
        any_ok = False
        for provider in self.providers:
            try:
                if provider.publish_txt_record(name, value, ttl):
                    any_ok = True
            except Exception:
                continue
        return any_ok

    def delete_txt_record(self, name: str, value: Optional[str] = None) -> bool:
        any_ok = False
        for provider in self.providers:
            try:
                if provider.delete_txt_record(name, value):
                    any_ok = True
            except Exception:
                continue
        return any_ok
