"""Fetch public wall posts from peer zones into the local wall store.

Every peer is untrusted. A post from zone Z is stored only when:

  - it parses and its signature verifies against its embedded key;
  - its username is a registration name (``USERNAME_RE``);
  - its author is in Z (``post.zone == Z``), so a peer can speak only for
    its own users;
  - it is not dated more than ``FUTURE_SKEW_SECONDS`` ahead, nor older than
    the store's max age;
  - the node's block list does not cover it (a zone on the block list is
    not fetched at all);
  - its text passes ``text_problem`` at the wire ceiling;
  - its key equals the key in the author's identity record, read from
    ``identity_domain(username, Z)`` and signed by that same key, with a
    matching username. An author with any post not already stored
    exactly (same wire, from this zone) is looked up on every fetch,
    before any of their posts is accepted, and every post of theirs is
    checked against that one answer, whatever order the peer served them
    in. No cached key ever admits a new post. Authors whose posts are all
    already stored are not looked up. When the newest identity records
    tie on timestamp with different keys, the identity is ambiguous and
    nothing new is admitted;
  - lookups per zone per fetch are capped at
    ``MAX_IDENTITY_LOOKUPS_PER_ZONE``, taken round-robin over the authors
    that need one, from where the previous fetch of that zone stopped, so
    n such authors are all reached within ceil(n / cap) fetches.

Each zone is handled on its own: an exception for one zone is logged and
the tick moves to the next. The store's absence rule makes an author's
delete on the peer propagate on the next tick. Every post the peer served
that parsed, verified and belongs to the zone counts as present for that
rule, even when its author could not be checked this tick, so a failed
identity lookup never deletes stored posts. A read cut at
``MAX_POSTS_PER_ZONE`` skips the rule for that tick.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

from dmp.core.identity import IdentityRecord, identity_domain
from dmp.core.wall import (
    MAX_CHARS_HARD,
    USERNAME_RE,
    WallPost,
    text_problem,
    wall_index_name,
)
from dmp.server.wall_store import WallStore

log = logging.getLogger(__name__)

FUTURE_SKEW_SECONDS = 300
# Most wall values read from one zone per tick. Bounds the signature checks
# and identity lookups a single hostile zone can cost us.
MAX_POSTS_PER_ZONE = 200
# Most identity queries (cache misses) one zone may cost per tick. A zone
# naming many authors whose identity names never answer would otherwise
# hold the single worker thread for a resolver timeout per author.
MAX_IDENTITY_LOOKUPS_PER_ZONE = 20


def _norm_zone(zone: str) -> str:
    return (zone or "").strip().rstrip(".").lower()


class WallWorker:
    def __init__(
        self,
        store: WallStore,
        reader,
        zones_provider: Callable[[], List[str]],
        *,
        own_zone: str,
        interval_seconds: int = 300,
    ) -> None:
        self._store = store
        self._reader = reader
        self._zones_provider = zones_provider
        self._own_zone = _norm_zone(own_zone)
        self._interval = max(1, int(interval_seconds))
        # zone -> last username looked up there, so the next fetch of that
        # zone starts after it (round-robin over authors needing lookups).
        self._lookup_after: Dict[str, str] = {}
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="dmp-wall-worker", daemon=True
        )
        self._thread.start()
        log.info(
            "wall worker started: own_zone=%s interval=%ds",
            self._own_zone or "(none)",
            self._interval,
        )

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is None:
            return
        thread.join(timeout=timeout)
        if thread.is_alive():
            log.warning(
                "wall worker did not stop within %.1fs; its thread is still "
                "running (likely blocked in a DNS query)",
                timeout,
            )
            return
        self._thread = None

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick_once()
            except Exception:
                log.exception("wall tick raised; continuing")
            self._stop_event.wait(self._interval)

    # ------------------------------------------------------------------
    # tick
    # ------------------------------------------------------------------

    def tick_once(self, now: Optional[int] = None) -> int:
        """Run one fetch pass. Returns the number of new posts stored."""
        now_i = int(time.time()) if now is None else int(now)
        try:
            self._store.sweep(now_i)
        except Exception:
            log.exception("wall sweep failed; continuing with fetch")
        try:
            raw_zones = list(self._zones_provider() or ())
        except Exception:
            log.exception("wall zones provider raised; nothing to fetch")
            return 0

        added = 0
        done = set()
        for raw in raw_zones:
            if self._stop_event.is_set():
                break
            zone = _norm_zone(raw) if isinstance(raw, str) else ""
            if not zone or zone == self._own_zone or zone in done:
                continue
            if self._store.is_zone_blocked(zone):
                done.add(zone)
                continue
            done.add(zone)
            try:
                added += self._fetch_zone(zone, now_i)
            except Exception:
                log.exception("wall fetch from %s failed; skipping zone", zone)
        return added

    def _fetch_zone(self, zone: str, now: int) -> int:
        if self._reader is None:
            return 0
        values = self._reader.query_txt_record(wall_index_name(zone))
        if not values:
            # Absent or unreachable: leave what we hold alone.
            return 0
        truncated = len(values) > MAX_POSTS_PER_ZONE
        present: Set[Tuple[str, str, str]] = set()
        # Candidates per author, in first-seen order; the identity check
        # runs after the whole read, so record order cannot matter.
        by_author: Dict[str, List[Tuple[WallPost, str]]] = {}
        for wire in values[:MAX_POSTS_PER_ZONE]:
            if self._stop_event.is_set():
                # Shutting down: drop this zone's partial read entirely.
                return 0
            if not isinstance(wire, str):
                continue
            post = WallPost.parse_and_verify(wire)
            if post is None:
                continue
            if not post.zone or post.zone != zone:
                continue
            if USERNAME_RE.fullmatch(post.username) is None:
                continue
            present.add((post.username, post.zone, post.post_id_hex))
            if post.ts > now + FUTURE_SKEW_SECONDS:
                continue
            if post.ts < now - self._store.max_age_seconds:
                continue
            if self._store.is_blocked(post, origin=zone):
                continue
            if text_problem(post.text, MAX_CHARS_HARD) is not None:
                continue
            by_author.setdefault(post.username, []).append((post, wire))
        stored = self._store.remote_wires(zone)
        # Authors with a candidate not already stored exactly; only they
        # need a lookup, and only their new candidates can be admitted.
        new_by_author: Dict[str, List[Tuple[WallPost, str]]] = {}
        for username, candidates in by_author.items():
            fresh = [
                (p, w)
                for p, w in candidates
                if stored.get((p.username, p.zone, p.post_id_hex)) != w
            ]
            if fresh:
                new_by_author[username] = fresh
        # Candidates already stored exactly go back to the store unchanged
        # (a no-op insert), so the absence rule sees the whole read.
        kept: List[Tuple[WallPost, str]] = [
            (p, w)
            for candidates in by_author.values()
            for p, w in candidates
            if stored.get((p.username, p.zone, p.post_id_hex)) == w
        ]
        for username in self._lookup_order(zone, list(new_by_author)):
            if self._stop_event.is_set():
                return 0
            self._lookup_after[zone] = username
            spk = self._lookup_spk(username, zone)
            if spk is None:
                # Unknown or ambiguous: accept nothing new. The posts stay
                # in ``present``, so nothing stored is removed either.
                continue
            kept.extend(
                (p, w) for p, w in new_by_author[username] if p.ed25519_spk == spk
            )
        if not kept:
            return 0
        return self._store.ingest_remote(
            zone, kept, now, present=present, apply_absence=not truncated
        )

    # ------------------------------------------------------------------
    # identity
    # ------------------------------------------------------------------

    def _lookup_order(self, zone: str, authors: List[str]) -> List[str]:
        """Up to ``MAX_IDENTITY_LOOKUPS_PER_ZONE`` of ``authors``, in name
        order starting after the last one looked up in ``zone``."""
        names = sorted(authors)
        last = self._lookup_after.get(zone)
        if last is not None:
            names = [n for n in names if n > last] + [n for n in names if n <= last]
        return names[:MAX_IDENTITY_LOOKUPS_PER_ZONE]

    def _lookup_spk(self, username: str, zone: str) -> Optional[bytes]:
        """Key from the newest verifying identity record for ``username``.

        None when the lookup fails, nothing verifies, or the newest
        timestamp is shared by records with different keys (DNS gives no
        order to choose between them).
        """
        try:
            values = self._reader.query_txt_record(identity_domain(username, zone))
        except Exception:
            log.info("wall: identity lookup for %s@%s failed", username, zone)
            return None
        best: Optional[IdentityRecord] = None
        keys_at_best: Set[bytes] = set()
        for value in values or ():
            if not isinstance(value, str):
                continue
            parsed = IdentityRecord.parse_and_verify(value)
            if parsed is None:
                continue
            rec = parsed[0]
            if rec.username != username:
                continue
            if best is None or rec.ts > best.ts:
                best = rec
                keys_at_best = {bytes(rec.ed25519_spk)}
            elif rec.ts == best.ts:
                keys_at_best.add(bytes(rec.ed25519_spk))
        if best is None:
            return None
        if len(keys_at_best) > 1:
            log.info(
                "wall: identity for %s@%s is ambiguous (tied records, "
                "different keys); admitting nothing new",
                username,
                zone,
            )
            return None
        return bytes(best.ed25519_spk)
