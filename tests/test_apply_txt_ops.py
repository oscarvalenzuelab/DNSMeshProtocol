"""One UPDATE's deletes and adds apply all together or not at all.

A prekey refresh replaces the whole prekey RRset in one UPDATE: delete the
old values, add the new ones. Applied one by one, a failure part way left
the name half replaced or empty, and senders then fell back to the
long-term key.
"""

import pytest

from dmp.network.memory import InMemoryDNSStore
from dmp.storage.sqlite_store import SqliteMailboxStore


@pytest.fixture(params=["sqlite", "memory"])
def store(request, tmp_path):
    if request.param == "sqlite":
        s = SqliteMailboxStore(str(tmp_path / "records.db"))
        yield s
        s.close()
    else:
        yield InMemoryDNSStore()


def test_apply_txt_ops_is_all_or_nothing(store):
    store.publish_txt_record("prekeys.x", "a", ttl=60)
    store.publish_txt_record("prekeys.x", "b", ttl=60)
    ok = store.apply_txt_ops(
        [
            ("delete", "prekeys.x", "a", 60),
            ("add", "prekeys.x", "c", 60),
            ("add", "prekeys.x", None, 60),  # invalid: an add needs a value
        ]
    )
    assert ok is False
    assert sorted(store.query_txt_record("prekeys.x")) == ["a", "b"]


def test_apply_txt_ops_replaces_on_success(store):
    store.publish_txt_record("prekeys.x", "a", ttl=60)
    ok = store.apply_txt_ops(
        [
            ("delete", "prekeys.x", "a", 60),
            ("add", "prekeys.x", "c", 60),
            ("add", "prekeys.x", "d", 60),
        ]
    )
    assert ok is True
    assert sorted(store.query_txt_record("prekeys.x")) == ["c", "d"]


def test_apply_txt_ops_delete_absent_is_ok(store):
    ok = store.apply_txt_ops(
        [("delete", "prekeys.x", "gone", 60), ("add", "prekeys.x", "c", 60)]
    )
    assert ok is True
    assert store.query_txt_record("prekeys.x") == ["c"]


def test_apply_txt_ops_unknown_op_fails_whole(store):
    store.publish_txt_record("prekeys.x", "a", ttl=60)
    ok = store.apply_txt_ops(
        [("delete", "prekeys.x", "a", 60), ("frobnicate", "prekeys.x", "z", 60)]
    )
    assert ok is False
    assert store.query_txt_record("prekeys.x") == ["a"]
