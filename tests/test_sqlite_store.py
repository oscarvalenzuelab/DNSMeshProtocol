"""Tests for the sqlite-backed persistent DNS record store."""

import os
import sqlite3
import time

import pytest

from dmp.network.base import DNSRecordStore
from dmp.storage.sqlite_store import SqliteMailboxStore


@pytest.fixture
def store(tmp_path):
    db = tmp_path / "test.db"
    s = SqliteMailboxStore(str(db))
    yield s
    s.close()


class TestSqliteMailboxStore:
    def test_implements_store_abc(self, store):
        assert isinstance(store, DNSRecordStore)

    def test_publish_and_query(self, store):
        assert store.publish_txt_record("a.example.com", "value-1", ttl=60)
        assert store.query_txt_record("a.example.com") == ["value-1"]

    def test_missing_returns_none(self, store):
        assert store.query_txt_record("nope.example.com") is None

    def test_distinct_values_append_to_rrset(self, store):
        """Two different values at the same name coexist (DNS RRset semantics)."""
        store.publish_txt_record("a.example.com", "first", ttl=60)
        store.publish_txt_record("a.example.com", "second", ttl=60)
        assert store.query_txt_record("a.example.com") == ["first", "second"]

    def test_identical_republish_refreshes_ttl(self, store):
        """Re-publishing the exact same value deduplicates but keeps the row."""
        store.publish_txt_record("a.example.com", "same", ttl=60)
        store.publish_txt_record("a.example.com", "same", ttl=60)
        assert store.query_txt_record("a.example.com") == ["same"]

    def test_delete_by_name(self, store):
        store.publish_txt_record("a.example.com", "v1", ttl=60)
        assert store.delete_txt_record("a.example.com")
        assert store.query_txt_record("a.example.com") is None

    def test_delete_missing_returns_false(self, store):
        assert not store.delete_txt_record("ghost.example.com")

    def test_expired_record_invisible_to_query(self, store):
        store.publish_txt_record("ephemeral.example.com", "v", ttl=0)
        # ttl=0 means expires_at == now; the query filter uses strict ">".
        assert store.query_txt_record("ephemeral.example.com") is None

    def test_cleanup_expired_removes_old_rows(self, store):
        store.publish_txt_record("ephemeral.example.com", "v", ttl=0)
        store.publish_txt_record("fresh.example.com", "v", ttl=600)
        # Records with ttl=0 are already expired.
        deleted = store.cleanup_expired()
        assert deleted == 1
        # Fresh one still counts.
        assert store.record_count() == 1

    def test_record_count_tracks_live_records(self, store):
        store.publish_txt_record("a.example.com", "v", ttl=600)
        store.publish_txt_record("b.example.com", "v", ttl=600)
        assert store.record_count() == 2

    def test_list_names_sorted(self, store):
        store.publish_txt_record("b.example.com", "v", ttl=60)
        store.publish_txt_record("a.example.com", "v", ttl=60)
        assert store.list_names() == ["a.example.com", "b.example.com"]

    def test_persistence_across_reopen(self, tmp_path):
        db = str(tmp_path / "persist.db")
        s1 = SqliteMailboxStore(db)
        s1.publish_txt_record("persisted.example.com", "hello", ttl=600)
        s1.close()

        s2 = SqliteMailboxStore(db)
        assert s2.query_txt_record("persisted.example.com") == ["hello"]
        s2.close()

    def test_opens_pre_m24_db_without_new_columns(self, tmp_path):
        """A DB created before M2.4 has no stored_ts or value_hash columns.
        Opening it through the current SqliteMailboxStore must run the
        ALTER TABLE migrations BEFORE creating the anti-entropy indexes —
        otherwise CREATE INDEX on stored_ts or value_hash raises
        `no such column` and every upgraded node is unable to start.
        """
        import sqlite3

        db = str(tmp_path / "pre_m24.db")
        # Hand-craft the pre-M2.4 schema: no stored_ts, no value_hash.
        con = sqlite3.connect(db)
        con.executescript("""
            CREATE TABLE records (
                name       TEXT NOT NULL,
                value      TEXT NOT NULL,
                ttl        INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (name, value)
            );
            CREATE INDEX idx_records_name    ON records(name);
            CREATE INDEX idx_records_expires ON records(expires_at);
            """)
        import time as _time

        now = int(_time.time())
        con.execute(
            "INSERT INTO records (name, value, ttl, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            ("legacy.example.com", "pre-m24-value", 300, now, now + 300),
        )
        con.commit()
        con.close()

        # Opening through the current store must succeed — migrations run
        # first, then the indexes are created on the upgraded schema.
        s = SqliteMailboxStore(db)
        try:
            # Legacy row still readable.
            assert s.query_txt_record("legacy.example.com") == ["pre-m24-value"]
            # New write works and carries a stored_ts.
            s.publish_txt_record("fresh.example.com", "post-migration", ttl=300)
            records = list(s.iter_records_since(cursor=(0, "", "")))
            names = {r.name for r in records}
            assert "legacy.example.com" in names
            assert "fresh.example.com" in names
        finally:
            s.close()


class TestClientOverSqlite:
    """Exercise the full client send/receive flow over the sqlite store."""

    def test_roundtrip_over_sqlite(self, tmp_path):
        from dmp.client.client import DMPClient

        store = SqliteMailboxStore(str(tmp_path / "mesh.db"))
        try:
            alice = DMPClient(
                "alice",
                "apass",
                domain="mesh.test",
                store=store,
                intro_queue_path=":memory:",
                prekey_store_path=":memory:",
            )
            bob = DMPClient(
                "bob",
                "bpass",
                domain="mesh.test",
                store=store,
                intro_queue_path=":memory:",
                prekey_store_path=":memory:",
            )
            alice.add_contact(
                "bob",
                bob.get_public_key_hex(),
                signing_key_hex=bob.get_signing_public_key_hex(),
            )
            bob.add_contact(
                "alice",
                alice.get_public_key_hex(),
                signing_key_hex=alice.get_signing_public_key_hex(),
            )

            assert alice.send_message("bob", "hello from sqlite")
            inbox = bob.receive_messages()
            assert len(inbox) == 1
            assert inbox[0].plaintext == b"hello from sqlite"
        finally:
            store.close()

    def test_roundtrip_survives_restart(self, tmp_path):
        from dmp.client.client import DMPClient

        db = str(tmp_path / "persist.db")

        # Phase 1: alice sends while bob is "offline". Close the store.
        store1 = SqliteMailboxStore(db)
        alice = DMPClient(
            "alice",
            "apass",
            domain="mesh.test",
            store=store1,
            intro_queue_path=":memory:",
            prekey_store_path=":memory:",
        )
        bob_for_keys = DMPClient(
            "bob",
            "bpass",
            domain="mesh.test",
            store=store1,
            intro_queue_path=":memory:",
            prekey_store_path=":memory:",
        )
        alice.add_contact(
            "bob",
            bob_for_keys.get_public_key_hex(),
            signing_key_hex=bob_for_keys.get_signing_public_key_hex(),
        )
        assert alice.send_message("bob", "picked up after restart")
        store1.close()

        # Phase 2: new process, new store handle, new bob client reads.
        # bob must pin alice — without a pin, the slot walk drops every
        # manifest unless ``allow_tofu=True`` (P0-3 default-deny).
        store2 = SqliteMailboxStore(db)
        try:
            bob = DMPClient(
                "bob",
                "bpass",
                domain="mesh.test",
                store=store2,
                intro_queue_path=":memory:",
                prekey_store_path=":memory:",
            )
            bob.add_contact(
                "alice",
                alice.get_public_key_hex(),
                signing_key_hex=alice.get_signing_public_key_hex(),
            )
            inbox = bob.receive_messages()
            assert len(inbox) == 1
            assert inbox[0].plaintext == b"picked up after restart"
        finally:
            store2.close()


class TestSchemaVersion:
    def test_fresh_database_is_stamped(self, tmp_path):
        db = str(tmp_path / "a.db")
        SqliteMailboxStore(db).close()
        with sqlite3.connect(db) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 1

    def test_unstamped_database_opens_and_keeps_its_records(self, tmp_path):
        """Every node in use today has a database with version 0."""
        db = str(tmp_path / "a.db")
        s = SqliteMailboxStore(db)
        s.publish_txt_record("a.example.com", "v", ttl=600)
        s._conn.execute("PRAGMA user_version = 0")
        s.close()

        s = SqliteMailboxStore(db)
        assert s.query_txt_record("a.example.com") == ["v"]
        assert s._conn.execute("PRAGMA user_version").fetchone()[0] == 1
        s.close()

    def test_newer_database_is_refused_and_left_alone(self, tmp_path):
        db = str(tmp_path / "a.db")
        with sqlite3.connect(db) as conn:
            conn.execute("CREATE TABLE something_new (x)")
            conn.execute("PRAGMA user_version = 2")
        conn.close()

        with pytest.raises(RuntimeError, match="schema version 2"):
            SqliteMailboxStore(db)

        with sqlite3.connect(db) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
            tables = conn.execute("SELECT name FROM sqlite_master").fetchall()
            assert tables == [("something_new",)]

    def test_version_is_never_lowered(self, tmp_path, monkeypatch):
        """A newer process upgrades the database while an older one opens it."""
        db = str(tmp_path / "a.db")
        migrate = SqliteMailboxStore._migrate

        def upgraded_meanwhile(store):
            with sqlite3.connect(db) as conn:
                conn.execute("PRAGMA user_version = 2")
            conn.close()
            migrate(store)

        monkeypatch.setattr(SqliteMailboxStore, "_migrate", upgraded_meanwhile)
        with pytest.raises(RuntimeError, match="schema version 2"):
            SqliteMailboxStore(db)
        with sqlite3.connect(db) as conn:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
