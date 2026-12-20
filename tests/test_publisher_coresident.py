"""Cloudflare and Route53 publishers must not wipe co-resident records.

DMP's writer contract is "publish appends, delete removes only the value
you name". Both cloud publishers used to replace whatever sat at the name:
Cloudflare PUT the new value over the first TXT record it found, Route53
UPSERTed a one-value RRset. In a shared zone that deletes other users'
records and the zone owner's own TXT (site verification, SPF).

Both fakes are stateful and model the provider's own rules, so a test only
passes if the publisher leaves the zone in the right state. No network,
no credentials:

* Cloudflare: a fake ``requests`` module serving the v4 ``dns_records``
  endpoints (list with name/type filter and pagination, create with the
  identical-record rejection, update, delete).
* Route53: the real boto3 client, with its HTTP layer replaced through
  botocore's event hooks. Parameters are validated against the real
  service model and errors arrive as the real ``ClientError`` subclasses.
  The fake enforces Route53's batch rules: changes apply atomically,
  CREATE fails on an existing RRset, DELETE must match the current TTL
  and values exactly.
"""

import copy
import itertools
from typing import Dict, List, Optional, Tuple

import pytest

from dmp.network.dns_publisher import (
    CloudflarePublisher,
    Route53Publisher,
    _split_txt_value,
)

NAME = "chunk-0001-abc.shared.example.com"
VERIFY = "google-site-verification=Zq3x9-unrelated-owner-token"
SPF = "v=spf1 include:_spf.example.net ~all"
DMP_A = "v=dmp1;t=chunk;alice-payload"
DMP_B = "v=dmp1;t=chunk;bob-payload"


# ---------------------------------------------------------------------------
# Cloudflare fake
# ---------------------------------------------------------------------------


class _Resp:
    def __init__(self, body: dict):
        self._body = body

    def json(self) -> dict:
        return self._body


class FakeCloudflare:
    """In-memory model of the Cloudflare v4 dns_records API for one zone."""

    def __init__(self, base_url: str):
        self.base_url = base_url
        self.records: Dict[str, dict] = {}
        self._ids = itertools.count(1)
        self.calls: List[Tuple[str, str]] = []
        # Records hidden from list calls, to model a write that lands
        # between another publisher's list and its create.
        self.hidden_from_list: set = set()

    def seed(self, rtype: str, name: str, content: str, ttl: int = 3600) -> str:
        rid = f"rec{next(self._ids)}"
        self.records[rid] = {
            "id": rid,
            "type": rtype,
            "name": name,
            "content": content,
            "ttl": ttl,
            "proxied": False,
        }
        return rid

    def at(self, name: str, rtype: Optional[str] = None) -> List[str]:
        return sorted(
            r["content"]
            for r in self.records.values()
            if r["name"] == name and (rtype is None or r["type"] == rtype)
        )

    def _rid(self, url: str) -> str:
        assert url.startswith(self.base_url + "/"), url
        return url[len(self.base_url) + 1 :]

    # requests-compatible surface ------------------------------------

    def get(self, url, headers=None, params=None):
        self.calls.append(("GET", url))
        assert url == self.base_url
        params = dict(params or {})
        rows = [
            r
            for rid, r in sorted(self.records.items(), key=lambda kv: int(kv[0][3:]))
            if rid not in self.hidden_from_list
            and ("name" not in params or r["name"] == params["name"])
            and ("type" not in params or r["type"] == params["type"])
        ]
        per_page = int(params.get("per_page", 100))
        page = int(params.get("page", 1))
        total_pages = max(1, -(-len(rows) // per_page))
        chunk = rows[(page - 1) * per_page : page * per_page]
        return _Resp(
            {
                "success": True,
                "errors": [],
                "result": copy.deepcopy(chunk),
                "result_info": {
                    "page": page,
                    "per_page": per_page,
                    "count": len(chunk),
                    "total_count": len(rows),
                    "total_pages": total_pages,
                },
            }
        )

    def post(self, url, headers=None, json=None):
        self.calls.append(("POST", url))
        assert url == self.base_url
        for r in self.records.values():
            if (r["type"], r["name"], r["content"]) == (
                json["type"],
                json["name"],
                json["content"],
            ):
                return _Resp(
                    {
                        "success": False,
                        "errors": [
                            {
                                "code": 81058,
                                "message": "An identical record already exists.",
                            }
                        ],
                        "result": None,
                    }
                )
        rid = self.seed(json["type"], json["name"], json["content"], json["ttl"])
        return _Resp({"success": True, "errors": [], "result": self.records[rid]})

    def _update(self, method, url, json):
        self.calls.append((method, url))
        rid = self._rid(url)
        if rid not in self.records:
            return _Resp({"success": False, "errors": [{"code": 81044}]})
        if method == "PUT":
            self.records[rid] = {"id": rid, "proxied": False, **json}
        else:
            self.records[rid].update(json)
        return _Resp({"success": True, "errors": [], "result": self.records[rid]})

    def put(self, url, headers=None, json=None):
        return self._update("PUT", url, json)

    def patch(self, url, headers=None, json=None):
        return self._update("PATCH", url, json)

    def delete(self, url, headers=None):
        self.calls.append(("DELETE", url))
        rid = self._rid(url)
        if self.records.pop(rid, None) is None:
            return _Resp({"success": False, "errors": [{"code": 81044}]})
        return _Resp({"success": True, "errors": [], "result": {"id": rid}})


def _cf(fake: Optional[FakeCloudflare] = None):
    pub = CloudflarePublisher(zone_id="zone123", api_token="not-a-real-token")
    fake = fake or FakeCloudflare(pub.base_url)
    pub._requests = lambda: fake
    return pub, fake


class TestCloudflareKeepsCoResidentRecords:
    def test_publish_leaves_unrelated_txt_and_other_types(self):
        pub, cf = _cf()
        cf.seed("TXT", NAME, VERIFY)
        cf.seed("A", NAME, "192.0.2.10")
        cf.seed("MX", NAME, "10 mail.example.com")

        assert pub.publish_txt_record(NAME, DMP_A, ttl=300) is True

        assert cf.at(NAME, "TXT") == sorted([VERIFY, DMP_A])
        assert cf.at(NAME, "A") == ["192.0.2.10"]
        assert cf.at(NAME, "MX") == ["10 mail.example.com"]

    def test_two_publishers_on_one_name_both_survive(self):
        pub_a, cf = _cf()
        pub_b, _ = _cf(cf)

        assert pub_a.publish_txt_record(NAME, DMP_A)
        assert pub_b.publish_txt_record(NAME, DMP_B)

        assert cf.at(NAME, "TXT") == sorted([DMP_A, DMP_B])

    def test_republish_same_value_does_not_duplicate(self):
        pub, cf = _cf()
        cf.seed("TXT", NAME, VERIFY)
        assert pub.publish_txt_record(NAME, DMP_A, ttl=300)
        assert pub.publish_txt_record(NAME, DMP_A, ttl=600)

        assert cf.at(NAME, "TXT") == sorted([VERIFY, DMP_A])
        mine = [r for r in cf.records.values() if r["content"] == DMP_A]
        assert mine[0]["ttl"] == 600
        verify = [r for r in cf.records.values() if r["content"] == VERIFY]
        assert verify[0]["ttl"] == 3600

    def test_existing_value_found_past_the_first_page(self):
        pub, cf = _cf()
        for i in range(130):
            cf.seed("TXT", NAME, f"v=dmp1;other-{i:03d}")
        cf.seed("TXT", NAME, DMP_A)

        assert pub.publish_txt_record(NAME, DMP_A)

        assert len(cf.at(NAME, "TXT")) == 131
        assert cf.at(NAME, "TXT").count(DMP_A) == 1

    def test_identical_record_created_concurrently_counts_as_published(self):
        # Another publisher created the same value after our list call.
        pub, cf = _cf()
        rid = cf.seed("TXT", NAME, DMP_A)
        cf.hidden_from_list.add(rid)

        assert pub.publish_txt_record(NAME, DMP_A) is True
        assert cf.at(NAME, "TXT") == [DMP_A]

    def test_value_stored_in_quoted_form_is_recognised(self):
        # A record added through the dashboard may hold the quoted form.
        pub, cf = _cf()
        cf.seed("TXT", NAME, VERIFY)
        cf.seed("TXT", NAME, f'"{DMP_A}"')

        assert pub.publish_txt_record(NAME, DMP_A, ttl=3600)
        assert len(cf.at(NAME, "TXT")) == 2
        assert pub.delete_txt_record(NAME, value=DMP_A)
        assert cf.at(NAME, "TXT") == [VERIFY]

    def test_delete_by_value_removes_only_that_value(self):
        pub, cf = _cf()
        cf.seed("TXT", NAME, VERIFY)
        cf.seed("TXT", NAME, SPF)
        cf.seed("A", NAME, "192.0.2.10")
        assert pub.publish_txt_record(NAME, DMP_A)

        assert pub.delete_txt_record(NAME, value=DMP_A) is True

        assert cf.at(NAME, "TXT") == sorted([VERIFY, SPF])
        assert cf.at(NAME, "A") == ["192.0.2.10"]

    def test_delete_without_value_is_refused_and_touches_nothing(self):
        pub, cf = _cf()
        cf.seed("TXT", NAME, VERIFY)
        assert pub.publish_txt_record(NAME, DMP_A)

        assert pub.delete_txt_record(NAME) is False

        assert cf.at(NAME, "TXT") == sorted([VERIFY, DMP_A])
        assert not [c for c in cf.calls if c[0] == "DELETE"]

    def test_delete_of_absent_value_touches_nothing(self):
        pub, cf = _cf()
        cf.seed("TXT", NAME, VERIFY)

        assert pub.delete_txt_record(NAME, value=DMP_A) is True

        assert cf.at(NAME, "TXT") == [VERIFY]
        assert not [c for c in cf.calls if c[0] == "DELETE"]

    def test_publish_reports_failure_when_list_fails(self):
        # A failed list must not be read as "nothing there" and lead to
        # a blind write.
        pub, cf = _cf()
        cf.get = lambda *a, **k: _Resp({"success": False, "errors": [{"code": 1}]})

        assert pub.publish_txt_record(NAME, DMP_A) is False
        assert cf.records == {}


# ---------------------------------------------------------------------------
# Route53 fake
# ---------------------------------------------------------------------------


class _HTTP:
    def __init__(self, status_code: int):
        self.status_code = status_code
        self.headers: dict = {}


def _fqdn(name: str) -> str:
    return name.rstrip(".").lower() + "."


class FakeRoute53:
    """Route53 hosted zone behind the real boto3 client's event hooks."""

    def __init__(self, client):
        self.sets: Dict[Tuple[str, str], dict] = {}
        self.change_calls = 0
        # Called with the parsed ChangeBatch before it is applied, to
        # model another writer landing between our read and our write.
        self.before_apply = None
        # When set, every change call is rejected with this message.
        self.reject_with: Optional[str] = None
        self.attach(client)

    def attach(self, client) -> None:
        """Serve another client from the same zone (a second publisher)."""
        client.meta.events.register(
            "provide-client-params.route53.*", self._stash_params
        )
        client.meta.events.register("before-call.route53.*", self._respond)

    def seed(self, name: str, rtype: str, values: List[str], ttl: int = 3600):
        self.sets[(_fqdn(name), rtype)] = {
            "TTL": ttl,
            "ResourceRecords": [{"Value": v} for v in values],
        }

    def txt(self, name: str) -> List[str]:
        rr = self.sets.get((_fqdn(name), "TXT"))
        return sorted(r["Value"] for r in rr["ResourceRecords"]) if rr else []

    def values(self, name: str, rtype: str) -> List[str]:
        rr = self.sets.get((_fqdn(name), rtype))
        return sorted(r["Value"] for r in rr["ResourceRecords"]) if rr else []

    def _stash_params(self, params, context, **kwargs):
        context["fake_params"] = copy.deepcopy(params)

    def _respond(self, model, context, **kwargs):
        params = context["fake_params"]
        if model.name == "ListResourceRecordSets":
            return self._list(params)
        if model.name == "ChangeResourceRecordSets":
            return self._change(params)
        raise AssertionError(f"unexpected Route53 call {model.name}")

    @staticmethod
    def _ok(body: dict):
        body = dict(body)
        body["ResponseMetadata"] = {"HTTPStatusCode": 200}
        return _HTTP(200), body

    @staticmethod
    def _invalid(msg: str):
        return _HTTP(400), {
            "Error": {"Code": "InvalidChangeBatch", "Message": msg},
            "ResponseMetadata": {"HTTPStatusCode": 400},
        }

    def _list(self, params):
        # Route53 returns sets in order starting AT OR AFTER the start
        # name/type, so the first set may belong to a different name.
        start = (_fqdn(params["StartRecordName"]), params.get("StartRecordType", ""))
        keys = sorted(k for k in self.sets if k >= start)
        limit = int(params.get("MaxItems", "300"))
        out = [
            {"Name": k[0], "Type": k[1], **copy.deepcopy(self.sets[k])}
            for k in keys[:limit]
        ]
        return self._ok(
            {
                "ResourceRecordSets": out,
                "IsTruncated": len(keys) > limit,
                "MaxItems": str(limit),
            }
        )

    def _change(self, params):
        self.change_calls += 1
        if self.before_apply:
            hook, self.before_apply = self.before_apply, None
            hook()
        if self.reject_with:
            return self._invalid(self.reject_with)
        staged = copy.deepcopy(self.sets)
        for change in params["ChangeBatch"]["Changes"]:
            rrs = change["ResourceRecordSet"]
            key = (_fqdn(rrs["Name"]), rrs["Type"])
            body = {"TTL": rrs["TTL"], "ResourceRecords": rrs["ResourceRecords"]}
            action = change["Action"]
            values = [r["Value"] for r in rrs["ResourceRecords"]]
            if action in ("CREATE", "UPSERT") and len(set(values)) != len(values):
                dup = next(v for v in values if values.count(v) > 1)
                return self._invalid(f"Duplicate Resource Record: '{dup}'")
            if action == "CREATE":
                if key in staged:
                    return self._invalid(f"Tried to create {key} but it already exists")
                staged[key] = body
            elif action == "DELETE":
                cur = staged.get(key)
                if cur is None:
                    return self._invalid(f"Tried to delete {key} but it was not found")
                same = cur["TTL"] == body["TTL"] and sorted(
                    r["Value"] for r in cur["ResourceRecords"]
                ) == sorted(r["Value"] for r in body["ResourceRecords"])
                if not same:
                    return self._invalid(
                        f"Tried to delete {key} but the values provided do not "
                        "match the current values"
                    )
                del staged[key]
            elif action == "UPSERT":
                staged[key] = body
            else:
                raise AssertionError(action)
        self.sets = staged
        return self._ok(
            {
                "ChangeInfo": {
                    "Id": "/change/C1",
                    "Status": "PENDING",
                    "SubmittedAt": "2026-01-01T00:00:00Z",
                }
            }
        )


def _q(value: str) -> str:
    return " ".join(f'"{c}"' for c in _split_txt_value(value))


def _r53(fake: Optional[FakeRoute53] = None):
    pub = Route53Publisher(
        hosted_zone_id="Z0000000000000",
        aws_access_key="AKIAFAKEFAKEFAKEFAKE",
        aws_secret_key="fake-secret-not-used",
    )
    if fake is None:
        fake = FakeRoute53(pub.client)
    else:
        fake.attach(pub.client)
    # Record backoff instead of sleeping.
    pub.sleeps = []
    pub._sleep = pub.sleeps.append
    return pub, fake


class TestRoute53KeepsCoResidentRecords:
    def test_publish_leaves_unrelated_txt_and_other_types(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])
        r53.seed(NAME, "MX", ["10 mail.example.com"])

        assert pub.publish_txt_record(NAME, DMP_A, ttl=300) is True

        assert r53.txt(NAME) == sorted([f'"{VERIFY}"', _q(DMP_A)])
        assert r53.values(NAME, "MX") == ["10 mail.example.com"]

    def test_two_publishers_on_one_name_both_survive(self):
        pub_a, r53 = _r53()
        pub_b, _ = _r53(r53)
        assert pub_a.client is not pub_b.client
        assert pub_a.publish_txt_record(NAME, DMP_A)
        assert pub_b.publish_txt_record(NAME, DMP_B)

        assert r53.txt(NAME) == sorted([_q(DMP_A), _q(DMP_B)])

    def test_republish_same_value_does_not_duplicate(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])
        assert pub.publish_txt_record(NAME, DMP_A)
        assert pub.publish_txt_record(NAME, DMP_A)

        assert r53.txt(NAME) == sorted([f'"{VERIFY}"', _q(DMP_A)])

    def test_long_value_round_trips_as_one_record(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])
        long_value = "v=dmp1;" + "x" * 600
        assert pub.publish_txt_record(NAME, long_value)
        assert pub.publish_txt_record(NAME, long_value)

        assert r53.txt(NAME) == sorted([f'"{VERIFY}"', _q(long_value)])
        assert pub.delete_txt_record(NAME, value=long_value)
        assert r53.txt(NAME) == [f'"{VERIFY}"']

    def test_neighbouring_name_is_not_mistaken_for_ours(self):
        # Route53 lists from the start name onwards; an RRset at the
        # next name must not be merged into ours.
        pub, r53 = _r53()
        r53.seed("zzz." + NAME, "TXT", [f'"{VERIFY}"'])

        assert pub.publish_txt_record(NAME, DMP_A)

        assert r53.txt(NAME) == [_q(DMP_A)]
        assert r53.txt("zzz." + NAME) == [f'"{VERIFY}"']

    def test_concurrent_writer_between_read_and_write_is_kept(self):
        # Bob's value lands after Alice read the RRset and before her
        # change applies. Alice's batch must not erase it.
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])
        r53.before_apply = lambda: r53.seed(
            NAME, "TXT", [f'"{VERIFY}"', _q(DMP_B)], ttl=3600
        )

        assert pub.publish_txt_record(NAME, DMP_A) is True

        assert r53.txt(NAME) == sorted([f'"{VERIFY}"', _q(DMP_A), _q(DMP_B)])

    def test_concurrent_create_of_a_new_name_is_kept(self):
        pub, r53 = _r53()
        r53.before_apply = lambda: r53.seed(NAME, "TXT", [_q(DMP_B)], ttl=300)

        assert pub.publish_txt_record(NAME, DMP_A) is True

        assert r53.txt(NAME) == sorted([_q(DMP_A), _q(DMP_B)])

    def test_gives_up_after_bounded_retries(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])
        n = itertools.count()

        def always_race():
            r53.seed(NAME, "TXT", [f'"{VERIFY}"', f'"other-{next(n)}"'])
            r53.before_apply = always_race

        r53.before_apply = always_race

        assert pub.publish_txt_record(NAME, DMP_A) is False
        assert _q(DMP_A) not in r53.txt(NAME)
        assert f'"{VERIFY}"' in r53.txt(NAME)
        assert r53.change_calls == Route53Publisher._MAX_ATTEMPTS
        # Backoff between attempts, none before the first.
        assert len(pub.sleeps) == Route53Publisher._MAX_ATTEMPTS - 1
        assert all(d > 0 for d in pub.sleeps)

    @pytest.mark.parametrize(
        "message",
        [
            "Duplicate Resource Record: '\"v=dmp1;t=chunk;alice-payload\"'",
            "Invalid Resource Record: FATAL problem: InvalidCharacterString "
            "(Value should be enclosed in quotation marks)",
            "RRSet of type TXT with DNS name chunk-0001-abc.shared.example.com. "
            "exceeds the maximum value length",
        ],
    )
    def test_batch_errors_that_cannot_succeed_are_not_retried(self, message):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])
        r53.reject_with = message

        assert pub.publish_txt_record(NAME, DMP_A) is False
        assert r53.change_calls == 1
        assert pub.sleeps == []
        assert r53.txt(NAME) == [f'"{VERIFY}"']

    def test_fake_rejects_a_duplicate_value_like_route53(self):
        # The guard the not-retried test relies on: a duplicate in one
        # RRset is an InvalidChangeBatch, not a silent collapse.
        pub, r53 = _r53()
        with pytest.raises(pub.client.exceptions.InvalidChangeBatch):
            pub.client.change_resource_record_sets(
                HostedZoneId="Z0000000000000",
                ChangeBatch={
                    "Changes": [
                        {
                            "Action": "CREATE",
                            "ResourceRecordSet": {
                                "Name": NAME,
                                "Type": "TXT",
                                "TTL": 300,
                                "ResourceRecords": [
                                    {"Value": _q(DMP_A)},
                                    {"Value": _q(DMP_A)},
                                ],
                            },
                        }
                    ]
                },
            )
        assert r53.sets == {}

    def test_delete_by_value_removes_only_that_value(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"', f'"{SPF}"'])
        r53.seed(NAME, "MX", ["10 mail.example.com"])
        assert pub.publish_txt_record(NAME, DMP_A)

        assert pub.delete_txt_record(NAME, value=DMP_A) is True

        assert r53.txt(NAME) == sorted([f'"{VERIFY}"', f'"{SPF}"'])
        assert r53.values(NAME, "MX") == ["10 mail.example.com"]

    def test_delete_last_value_removes_the_rrset(self):
        pub, r53 = _r53()
        assert pub.publish_txt_record(NAME, DMP_A, ttl=300)

        assert pub.delete_txt_record(NAME, value=DMP_A) is True

        assert (_fqdn(NAME), "TXT") not in r53.sets

    def test_delete_of_absent_value_touches_nothing(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])

        assert pub.delete_txt_record(NAME, value=DMP_A) is True

        assert r53.txt(NAME) == [f'"{VERIFY}"']
        assert r53.change_calls == 0

    def test_delete_without_value_still_refused(self):
        pub, r53 = _r53()
        r53.seed(NAME, "TXT", [f'"{VERIFY}"'])

        assert pub.delete_txt_record(NAME) is False
        assert r53.txt(NAME) == [f'"{VERIFY}"']
