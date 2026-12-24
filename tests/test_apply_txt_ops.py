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


def test_sqlite_rolls_back_a_real_failure_and_accepts_a_retry(tmp_path):
    """A database error after the delete has run must undo the delete."""
    s = SqliteMailboxStore(str(tmp_path / "records.db"))
    try:
        s.publish_txt_record("prekeys.x", "a", ttl=60)
        s._conn.execute(
            "CREATE TRIGGER boom BEFORE INSERT ON records "
            "WHEN NEW.value = 'boom' BEGIN SELECT RAISE(ABORT, 'boom'); END"
        )
        ops = [("delete", "prekeys.x", "a", 60), ("add", "prekeys.x", "boom", 60)]
        assert s.apply_txt_ops(ops) is False
        assert s.query_txt_record("prekeys.x") == ["a"]

        s._conn.execute("DROP TRIGGER boom")
        assert s.apply_txt_ops(
            [("delete", "prekeys.x", "a", 60), ("add", "prekeys.x", "c", 60)]
        )
        assert s.query_txt_record("prekeys.x") == ["c"]
    finally:
        s.close()


def test_sqlite_failed_commit_is_false_and_leaves_no_open_transaction(tmp_path):
    """COMMIT itself can fail (disk full, I/O error). That must answer
    False with the old records intact, not raise and leave the connection
    inside a transaction that blocks every later UPDATE."""
    s = SqliteMailboxStore(str(tmp_path / "records.db"))
    real = s._conn

    class CommitFails:
        def __getattr__(self, attr):
            return getattr(real, attr)

        def execute(self, sql, *args):
            if sql.strip().upper() == "COMMIT":
                raise RuntimeError("disk I/O error")
            return real.execute(sql, *args)

    try:
        s.publish_txt_record("prekeys.x", "a", ttl=60)
        s._conn = CommitFails()
        ops = [("delete", "prekeys.x", "a", 60), ("add", "prekeys.x", "b", 60)]
        assert s.apply_txt_ops(ops) is False
        s._conn = real
        assert not real.in_transaction
        assert s.query_txt_record("prekeys.x") == ["a"]
        assert s.apply_txt_ops(ops)
        assert s.query_txt_record("prekeys.x") == ["b"]
    finally:
        s._conn = real
        s.close()


class _FailingSql:
    """Wraps a sqlite connection; statements named in ``fail`` raise."""

    def __init__(self, real, fail):
        self._real = real
        self._fail = fail

    def __getattr__(self, attr):
        return getattr(self._real, attr)

    def execute(self, sql, *args):
        if sql.strip().upper() in self._fail:
            raise RuntimeError(f"{sql} failed")
        return self._real.execute(sql, *args)


def test_sqlite_busy_begin_is_false_not_raised(tmp_path):
    """A busy database can make BEGIN time out. That is a failed UPDATE
    (False), not an exception out of the store."""
    s = SqliteMailboxStore(str(tmp_path / "records.db"))
    real = s._conn
    try:
        s.publish_txt_record("prekeys.x", "a", ttl=60)
        s._conn = _FailingSql(real, {"BEGIN IMMEDIATE"})
        assert s.apply_txt_ops([("add", "prekeys.x", "b", 60)]) is False
        s._conn = real
        assert s.query_txt_record("prekeys.x") == ["a"]
    finally:
        s._conn = real
        s.close()


def test_sqlite_failed_rollback_still_leaves_no_open_transaction(tmp_path):
    """COMMIT fails and then the ROLLBACK statement fails too: the store
    must still end outside a transaction, or every later UPDATE fails."""
    s = SqliteMailboxStore(str(tmp_path / "records.db"))
    real = s._conn
    try:
        s.publish_txt_record("prekeys.x", "a", ttl=60)
        s._conn = _FailingSql(real, {"COMMIT", "ROLLBACK"})
        ops = [("delete", "prekeys.x", "a", 60), ("add", "prekeys.x", "b", 60)]
        assert s.apply_txt_ops(ops) is False
        s._conn = real
        assert not real.in_transaction
        assert s.query_txt_record("prekeys.x") == ["a"]
        assert s.apply_txt_ops(ops)
        assert s.query_txt_record("prekeys.x") == ["b"]
    finally:
        s._conn = real
        s.close()
