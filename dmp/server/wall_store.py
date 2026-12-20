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
import time
from dataclasses import dataclass
from typing import List, Optional, Sequence, Set, Tuple

from dmp.core.wall import WallPost, wall_rrset_name

logger = logging.getLogger(__name__)

_SCHEMA_VERSION = 3
_LOG_WINDOW_SECONDS = 86400
# Most peer zones whose posts are kept. Remote rows are capped at
# feed_size per origin and feed_size * this overall.
MAX_PEER_ORIGINS = 25
# Largest set of TXT values one wall answer carries, so it fits a DNS
# message.
WALL_ANSWER_BYTE_BUDGET = 48000
# Reads check the block list file for a change at most this often.
_BLOCKLIST_CHECK_SECONDS = 1.0

_SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS posts (
    post_id TEXT NOT NULL,
    username TEXT NOT NULL,
    zone TEXT NOT NULL,
    owner TEXT NOT NULL,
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
CREATE INDEX IF NOT EXISTS posts_owner ON posts(owner, zone);
CREATE TABLE IF NOT EXISTS post_log (
    username TEXT NOT NULL,
    zone TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS post_log_user ON post_log(username, zone, ts);
"""


def _norm(name: str) -> str:
    return (name or "").strip().rstrip(".").lower()


def _owner_of(username: str, zone: str) -> str:
    return _norm(wall_rrset_name(username, zone))


def _within_budget(rows: Sequence["WallRow"], byte_budget: int) -> List[str]:
    """Wires of ``rows`` in order, stopping before ``byte_budget`` is passed."""
    out: List[str] = []
    total = 0
    for r in rows:
        if total + len(r.wire) > byte_budget:
            break
        out.append(r.wire)
        total += len(r.wire)
    return out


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
        self._blocked_zones: Set[str] = set()
        self._blocked_posts: Set[Tuple[str, str, str]] = set()
        # (mtime_ns, size) of the block list as last loaded; None if absent.
        self._blocklist_stamp: Optional[Tuple[int, int]] = None
        self._blocklist_checked = 0.0
        self._blocklist_lock = threading.Lock()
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
        if cur_version < 3:
            # v1 keyed posts on post_id alone (squattable); v2 had no owner
            # column and a post_log without zone. Nothing shipped, so
            # rebuild rather than carry rows across.
            self._conn.execute("DROP TABLE IF EXISTS posts")
            self._conn.execute("DROP TABLE IF EXISTS post_log")
            self._conn.executescript(_SCHEMA_V3)
            self._conn.execute("PRAGMA user_version = 3")

    @property
    def max_age_seconds(self) -> int:
        return self._max_age

    # ------------------------------------------------------------------
    # block list
    # ------------------------------------------------------------------

    def _blocklist_file_stamp(self) -> Optional[Tuple[int, int]]:
        path = self._blocklist_path
        if not path:
            return None
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def _load_blocklist(self) -> None:
        """Read the block list file.

        Entries: ``author:<user>@<zone>``, ``zone:<zone>``,
        ``post:<user>@<zone>:<post_id>`` (that one row), or a bare
        ``<post_id>`` (every row with that id, whoever wrote it).
        """
        with self._blocklist_lock:
            self._blocklist_checked = time.monotonic()
            stamp = self._blocklist_file_stamp()
            ids: Set[str] = set()
            authors: Set[str] = set()
            zones: Set[str] = set()
            posts: Set[Tuple[str, str, str]] = set()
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
                    self._blocklist_stamp = stamp
                    return
                for line in lines:
                    entry = line.split("#", 1)[0].strip()
                    if not entry:
                        continue
                    if entry.startswith("author:"):
                        authors.add(entry[len("author:") :].strip().lower())
                    elif entry.startswith("zone:"):
                        zone = _norm(entry[len("zone:") :])
                        if zone:
                            zones.add(zone)
                    elif entry.startswith("post:"):
                        author, _, pid = entry[len("post:") :].rpartition(":")
                        user, at, zone = author.strip().rpartition("@")
                        pid = pid.strip().lower()
                        if at and user and _norm(zone) and pid:
                            posts.add((user.strip().lower(), _norm(zone), pid))
                        else:
                            logger.warning(
                                "wall block list entry %r is not "
                                "post:<user>@<zone>:<post_id>; ignored",
                                entry,
                            )
                    else:
                        ids.add(entry.lower())
            self._blocked_ids = ids
            self._blocked_authors = authors
            self._blocked_zones = zones
            self._blocked_posts = posts
            self._blocklist_stamp = stamp

    def _refresh_blocklist(self) -> None:
        """Reload the block list if its file changed; checks the file at
        most once per ``_BLOCKLIST_CHECK_SECONDS``."""
        if not self._blocklist_path:
            return
        if time.monotonic() - self._blocklist_checked < _BLOCKLIST_CHECK_SECONDS:
            return
        self._blocklist_checked = time.monotonic()
        if self._blocklist_file_stamp() != self._blocklist_stamp:
            self._load_blocklist()

    def _blocked(self, post_id: str, author: str, zone: str, origin: str) -> bool:
        user = author.rpartition("@")[0].lower()
        return (
            post_id in self._blocked_ids
            or author.lower() in self._blocked_authors
            or (user, _norm(zone), post_id.lower()) in self._blocked_posts
            or _norm(zone) in self._blocked_zones
            or _norm(origin) in self._blocked_zones
        )

    def is_blocked(self, post: WallPost, origin: str = "") -> bool:
        """True when the block list covers ``post`` (by id, by its
        qualified id, author, its zone, or the ``origin`` zone that
        served it)."""
        self._refresh_blocklist()
        return self._blocked(post.post_id_hex, post.author, post.zone, origin)

    def is_zone_blocked(self, zone: str) -> bool:
        self._refresh_blocklist()
        return _norm(zone) in self._blocked_zones

    # ------------------------------------------------------------------
    # writes
    # ------------------------------------------------------------------

    def _insert_local(self, post: WallPost, wire: str, now: int) -> bool:
        """Insert one local post and log it at receive time; caller holds
        the lock and commits. True when the row is new."""
        cur = self._conn.execute(
            """INSERT OR IGNORE INTO posts
               (post_id, username, zone, owner, origin, ts, text, wire,
                received_at, local)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
            (
                post.post_id_hex,
                post.username,
                post.zone,
                _owner_of(post.username, post.zone),
                post.zone,
                int(post.ts),
                post.text,
                wire,
                int(now),
            ),
        )
        if cur.rowcount <= 0:
            return False
        # Logged at the node's receive time, so a backdated post still
        # counts against today's limit.
        self._conn.execute(
            "INSERT INTO post_log (username, zone, ts) VALUES (?, ?, ?)",
            (post.username, post.zone, int(now)),
        )
        return True

    def add_local(self, post: WallPost, wire: str, now: int) -> None:
        with self._lock:
            self._insert_local(post, wire, now)
            self._conn.commit()

    def add_local_batch(
        self,
        username: str,
        zone: str,
        posts: Sequence[Tuple[WallPost, str]],
        now: int,
        *,
        daily_limit: int,
        deletes: Sequence[str] = (),
    ) -> bool:
        """Check the daily limit and write a packet's posts and deletes as
        one transaction.

        Posts already stored cost nothing. When the new posts would take
        ``username@zone`` past ``daily_limit`` in the last day, nothing is
        written (deletes included) and the result is False.
        """
        for post, _wire in posts:
            if post.username != username or post.zone != zone:
                raise ValueError("post author does not match the batch author")
        with self._lock:
            try:
                # Take the write lock before reading, so a second
                # connection to the same file cannot pass the same check.
                self._conn.execute("BEGIN IMMEDIATE")
                fresh: List[Tuple[WallPost, str]] = []
                seen: Set[str] = set()
                for post, wire in posts:
                    if post.post_id_hex in seen:
                        continue
                    seen.add(post.post_id_hex)
                    exists = self._conn.execute(
                        "SELECT 1 FROM posts WHERE username = ? AND zone = ? "
                        "AND post_id = ?",
                        (username, zone, post.post_id_hex),
                    ).fetchone()
                    if exists is None:
                        fresh.append((post, wire))
                used = self._conn.execute(
                    "SELECT COUNT(*) FROM post_log "
                    "WHERE username = ? AND zone = ? AND ts >= ?",
                    (username, zone, int(now) - _LOG_WINDOW_SECONDS),
                ).fetchone()[0]
                if fresh and int(used) + len(fresh) > int(daily_limit):
                    self._conn.rollback()
                    return False
                for wire in deletes:
                    self._conn.execute(
                        "DELETE FROM posts WHERE local = 1 AND username = ? "
                        "AND zone = ? AND wire = ?",
                        (username, zone, wire),
                    )
                for post, wire in fresh:
                    self._insert_local(post, wire, now)
                self._conn.commit()
                return True
            except BaseException:
                self._conn.rollback()
                raise

    def delete_local(self, author_username: str, zone: str, wire: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM posts WHERE local = 1 AND username = ? AND zone = ? "
                "AND wire = ?",
                (author_username, zone, wire),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def ingest_remote(
        self,
        origin_zone: str,
        posts: List[Tuple[WallPost, str]],
        now: int,
        *,
        present: Optional[Set[Tuple[str, str, str]]] = None,
        apply_absence: bool = True,
    ) -> int:
        """Store ``posts`` from ``origin_zone`` and apply the absence rule.

        Absence rule: a remote row from this origin, dated after the
        oldest post in ``posts``, that is not among what the origin served
        is treated as deleted by its author. Rows tied with the oldest
        timestamp are kept: they may have rolled off the origin's index. ``present`` is the set of
        ``(username, zone, post_id_hex)`` the origin served, including
        posts that could not be checked this time; when None, ``posts``
        stands for it. Only ``posts`` are inserted. ``apply_absence=False``
        skips the rule (the read was incomplete). The remote caps (see
        ``sweep``) are applied in the same transaction.
        """
        added = 0
        with self._lock:
            try:
                for post, wire in posts:
                    cur = self._conn.execute(
                        """INSERT OR IGNORE INTO posts
                           (post_id, username, zone, owner, origin, ts, text,
                            wire, received_at, local)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                        (
                            post.post_id_hex,
                            post.username,
                            post.zone,
                            _owner_of(post.username, post.zone),
                            origin_zone,
                            int(post.ts),
                            post.text,
                            wire,
                            int(now),
                        ),
                    )
                    added += cur.rowcount
                if posts and apply_absence:
                    keep = {(p.username, p.zone, p.post_id_hex) for p, _ in posts}
                    if present is not None:
                        keep |= set(present)
                    oldest = min(int(p.ts) for p, _ in posts)
                    rows = self._conn.execute(
                        "SELECT rowid, username, zone, post_id FROM posts "
                        "WHERE local = 0 AND origin = ? AND ts > ?",
                        (origin_zone, oldest),
                    ).fetchall()
                    gone = [(r[0],) for r in rows if (r[1], r[2], r[3]) not in keep]
                    self._conn.executemany("DELETE FROM posts WHERE rowid = ?", gone)
                self._cap_remote()
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
        return added

    def _cap_remote(self) -> int:
        """Cap remote rows at feed_size per origin, then feed_size *
        MAX_PEER_ORIGINS overall, newest kept. Local rows are never
        counted or removed. Caller holds the lock and commits."""
        cur = self._conn.execute(
            """DELETE FROM posts WHERE local = 0 AND rowid IN (
                   SELECT rowid FROM (
                       SELECT rowid, ROW_NUMBER() OVER (
                           PARTITION BY origin
                           ORDER BY ts DESC, post_id DESC) AS rn
                       FROM posts WHERE local = 0)
                   WHERE rn > ?)""",
            (self._feed_size,),
        )
        removed = cur.rowcount
        cur = self._conn.execute(
            """DELETE FROM posts WHERE local = 0 AND rowid NOT IN (
                   SELECT rowid FROM posts WHERE local = 0
                   ORDER BY ts DESC, post_id DESC LIMIT ?)""",
            (self._feed_size * MAX_PEER_ORIGINS,),
        )
        return removed + cur.rowcount

    def sweep(self, now: int) -> int:
        """Reload the block list and apply retention.

        Every row older than max_age goes. Blocked remote rows go, so they
        never hold a place; federation brings them back if unblocked.
        Blocked local rows stay stored and are only hidden, so a block can
        be undone. Local rows are removed by age only, never by count, so
        no peer can push this node's own posts out. Remote rows are
        capped at feed_size per origin, then feed_size * MAX_PEER_ORIGINS
        overall, newest kept.
        """
        with self._lock:
            try:
                self._load_blocklist()
                cur = self._conn.execute(
                    "DELETE FROM posts WHERE ts < ?", (int(now) - self._max_age,)
                )
                removed = cur.rowcount
                rows = self._conn.execute(
                    "SELECT rowid, post_id, username, zone, origin FROM posts "
                    "WHERE local = 0"
                ).fetchall()
                blocked = [
                    (r[0],)
                    for r in rows
                    if self._blocked(r[1], f"{r[2]}@{r[3]}", r[3], r[4])
                ]
                self._conn.executemany("DELETE FROM posts WHERE rowid = ?", blocked)
                removed += len(blocked)
                removed += self._cap_remote()
                self._conn.execute(
                    "DELETE FROM post_log WHERE ts < ?",
                    (int(now) - _LOG_WINDOW_SECONDS,),
                )
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
            return removed

    # ------------------------------------------------------------------
    # reads
    # ------------------------------------------------------------------

    def count_local_since(self, username: str, zone: str, since: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM post_log "
                "WHERE username = ? AND zone = ? AND ts >= ?",
                (username, zone, int(since)),
            ).fetchone()
        return int(row[0])

    def _rows(self, where: str, args: tuple) -> List[WallRow]:
        self._refresh_blocklist()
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
            if self._blocked(pid, author, zone, origin):
                continue
            out.append(WallRow(pid, author, origin, int(ts), text, wire, bool(local)))
        return out

    def list_feed(self, now: int) -> List[WallRow]:
        rows = self._rows("ts >= ?", (int(now) - self._max_age,))
        return rows[: self._feed_size]

    def local_wires_for(self, username: str, zone: str, now: int) -> List[str]:
        rows = self._rows(
            "local = 1 AND username = ? AND zone = ? AND ts >= ?",
            (username, zone, int(now) - self._max_age),
        )
        return _within_budget(rows, WALL_ANSWER_BYTE_BUDGET)

    def local_author_for_owner(self, owner: str, zone: str) -> Optional[str]:
        """Username of the local author in ``zone`` whose wall name is ``owner``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT username FROM posts WHERE owner = ? AND zone = ? "
                "AND local = 1 LIMIT 1",
                (_norm(owner), _norm(zone)),
            ).fetchone()
        return row[0] if row else None

    def index_wires(
        self, zone: str, now: int, byte_budget: int = WALL_ANSWER_BYTE_BUDGET
    ) -> List[str]:
        rows = self._rows(
            "local = 1 AND zone = ? AND ts >= ?",
            (zone, int(now) - self._max_age),
        )
        return _within_budget(rows[: self._feed_size], byte_budget)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
