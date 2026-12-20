"""Sqlite store for public wall posts.

Kept outside the expiring record store: wall posts have their own
retention (age and feed size), a moderation block list, and an
absence rule for remote deletions.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple

from dmp.core.wall import WallPost, wall_rrset_name

logger = logging.getLogger(__name__)

_SCHEMA_VERSION = 2
_LOG_WINDOW_SECONDS = 86400

_SCHEMA_V2 = """
CREATE TABLE IF NOT EXISTS posts (
    post_id TEXT NOT NULL,
    username TEXT NOT NULL,
    zone TEXT NOT NULL,
    origin TEXT NOT NULL,
    ts INTEGER NOT NULL,
    text TEXT NOT NULL,
    wire TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    local INTEGER NOT NULL,
    PRIMARY KEY (username, zone, post_id)
);
CREATE INDEX IF NOT EXISTS posts_ts ON posts(ts);
CREATE INDEX IF NOT EXISTS posts_origin ON posts(origin, ts);
CREATE TABLE IF NOT EXISTS post_log (
    username TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS post_log_user ON post_log(username, ts);
"""


@dataclass(frozen=True)
class WallRow:
    post_id: str
    author: str
    origin: str
    ts: int
    text: str
    wire: str
    local: bool


class WallStore:
    def __init__(
        self,
        db_path: str,
        *,
        max_age_seconds: int,
        feed_size: int,
        blocklist_path: Optional[str] = None,
    ) -> None:
        self._path = db_path
        self._max_age = int(max_age_seconds)
        self._feed_size = int(feed_size)
        self._blocklist_path = blocklist_path
        self._blocked_ids: Set[str] = set()
        self._blocked_authors: Set[str] = set()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._migrate()
        self._conn.commit()
        self._load_blocklist()

    def _migrate(self) -> None:
        cur_version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if cur_version > _SCHEMA_VERSION:
            raise RuntimeError(
                f"wall store at {self._path!r} has schema version "
                f"{cur_version}, but this binary only understands up to "
                f"{_SCHEMA_VERSION}."
            )
        if cur_version < 2:
            # v1 keyed posts on post_id alone (squattable); nothing shipped,
            # so rebuild rather than carry rows across.
            self._conn.execute("DROP TABLE IF EXISTS posts")
            self._conn.executescript(_SCHEMA_V2)
            self._conn.execute("PRAGMA user_version = 2")

    # ------------------------------------------------------------------
    # block list
    # ------------------------------------------------------------------

    def _load_blocklist(self) -> None:
        ids: Set[str] = set()
        authors: Set[str] = set()
        path = self._blocklist_path
        if path and os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    lines = fh.read().splitlines()
            except (OSError, UnicodeDecodeError) as exc:
                logger.warning(
                    "wall block list %r unreadable (%s); keeping previous list",
                    path,
                    exc,
                )
                return
            for line in lines:
                entry = line.split("#", 1)[0].strip()
                if not entry:
                    continue
                if entry.startswith("author:"):
                    authors.add(entry[len("author:") :].strip().lower())
                else:
                    ids.add(entry.lower())
        self._blocked_ids = ids
        self._blocked_authors = authors

    def _blocked(self, post_id: str, author: str) -> bool:
        return post_id in self._blocked_ids or author.lower() in self._blocked_authors

    def is_blocked(self, post: WallPost) -> bool:
        return self._blocked(post.post_id_hex, post.author)

    # ------------------------------------------------------------------
    # writes
    # ------------------------------------------------------------------

    def add_local(self, post: WallPost, wire: str, now: int) -> None:
        with self._lock:
            cur = self._conn.execute(
                """INSERT OR IGNORE INTO posts
                   (post_id, username, zone, origin, ts, text, wire,
                    received_at, local)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                (
                    post.post_id_hex,
                    post.username,
                    post.zone,
                    post.zone,
                    int(post.ts),
                    post.text,
                    wire,
                    int(now),
                ),
            )
            if cur.rowcount > 0:
                self._conn.execute(
                    "INSERT INTO post_log (username, ts) VALUES (?, ?)",
                    (post.username, int(post.ts)),
                )
            self._conn.commit()

    def delete_local(self, author_username: str, wire: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM posts WHERE local = 1 AND username = ? AND wire = ?",
                (author_username, wire),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def ingest_remote(
        self, origin_zone: str, posts: List[Tuple[WallPost, str]], now: int
    ) -> int:
        added = 0
        with self._lock:
            for post, wire in posts:
                cur = self._conn.execute(
                    """INSERT OR IGNORE INTO posts
                       (post_id, username, zone, origin, ts, text, wire,
                        received_at, local)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                    (
                        post.post_id_hex,
                        post.username,
                        post.zone,
                        origin_zone,
                        int(post.ts),
                        post.text,
                        wire,
                        int(now),
                    ),
                )
                added += cur.rowcount
            if posts:
                keep = {(p.username, p.zone, p.post_id_hex) for p, _ in posts}
                oldest = min(int(p.ts) for p, _ in posts)
                rows = self._conn.execute(
                    "SELECT rowid, username, zone, post_id FROM posts "
                    "WHERE local = 0 AND origin = ? AND ts >= ?",
                    (origin_zone, oldest),
                ).fetchall()
                gone = [(r[0],) for r in rows if (r[1], r[2], r[3]) not in keep]
                self._conn.executemany("DELETE FROM posts WHERE rowid = ?", gone)
            self._conn.commit()
        return added

    def sweep(self, now: int) -> int:
        with self._lock:
            self._load_blocklist()
            cur = self._conn.execute(
                "DELETE FROM posts WHERE ts < ?", (int(now) - self._max_age,)
            )
            removed = cur.rowcount
            cur = self._conn.execute(
                """DELETE FROM posts WHERE rowid NOT IN (
                       SELECT rowid FROM posts
                       ORDER BY ts DESC, post_id DESC LIMIT ?)""",
                (self._feed_size,),
            )
            removed += cur.rowcount
            self._conn.execute(
                "DELETE FROM post_log WHERE ts < ?",
                (int(now) - _LOG_WINDOW_SECONDS,),
            )
            self._conn.commit()
            return removed

    # ------------------------------------------------------------------
    # reads
    # ------------------------------------------------------------------

    def count_local_since(self, username: str, since: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM post_log WHERE username = ? AND ts >= ?",
                (username, int(since)),
            ).fetchone()
        return int(row[0])

    def _rows(self, where: str, args: tuple) -> List[WallRow]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT post_id, username, zone, origin, ts, text, wire, local "
                f"FROM posts WHERE {where} ORDER BY ts DESC, post_id DESC",
                args,
            )
            fetched = cur.fetchall()
        out: List[WallRow] = []
        for pid, user, zone, origin, ts, text, wire, local in fetched:
            author = f"{user}@{zone}"
            if self._blocked(pid, author):
                continue
            out.append(WallRow(pid, author, origin, int(ts), text, wire, bool(local)))
        return out

    def list_feed(self, now: int) -> List[WallRow]:
        rows = self._rows("ts >= ?", (int(now) - self._max_age,))
        return rows[: self._feed_size]

    def local_wires_for(self, username: str, now: int) -> List[str]:
        rows = self._rows(
            "local = 1 AND username = ? AND ts >= ?",
            (username, int(now) - self._max_age),
        )
        return [r.wire for r in rows]

    def local_author_for_owner(self, owner: str) -> Optional[str]:
        """Username of the local author whose wall name is ``owner``, if any."""
        target = (owner or "").strip().rstrip(".").lower()
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT username, zone FROM posts WHERE local = 1"
            ).fetchall()
        for username, zone in rows:
            if wall_rrset_name(username, zone).lower() == target:
                return username
        return None

    def index_wires(self, now: int, byte_budget: int = 48000) -> List[str]:
        rows = self._rows("local = 1 AND ts >= ?", (int(now) - self._max_age,))
        out: List[str] = []
        total = 0
        for r in rows[: self._feed_size]:
            if total + len(r.wire) > byte_budget:
                break
            out.append(r.wire)
            total += len(r.wire)
        return out

    def close(self) -> None:
        with self._lock:
            self._conn.close()
