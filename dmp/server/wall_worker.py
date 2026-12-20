"""Fetch public wall posts from peer zones into the local wall store.

Every peer is untrusted. A post from zone Z is stored only when:

  - it parses and its signature verifies against its embedded key;
  - its author is in Z (``post.zone == Z``), so a peer can speak only for
    its own users;
  - it is not dated more than ``FUTURE_SKEW_SECONDS`` ahead;
  - its key equals the key in the author's identity record, read from
    ``identity_domain(username, Z)`` and signed by that same key, with a
    matching username.

Each zone is handled on its own: an exception for one zone is logged and
the tick moves to the next. The store's absence rule makes an author's
delete on the peer propagate on the next tick.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from dmp.core.identity import IdentityRecord, identity_domain
from dmp.core.wall import WallPost, wall_index_name
from dmp.server.wall_store import WallStore

log = logging.getLogger(__name__)

FUTURE_SKEW_SECONDS = 300
# Most wall values read from one zone per tick. Bounds the signature checks
# and identity lookups a single hostile zone can cost us.
MAX_POSTS_PER_ZONE = 200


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
        identity_cache_seconds: int = 3600,
    ) -> None:
        self._store = store
        self._reader = reader
        self._zones_provider = zones_provider
        self._own_zone = _norm_zone(own_zone)
        self._interval = max(1, int(interval_seconds))
        self._identity_ttl = max(0, int(identity_cache_seconds))
        # (username, zone) -> (ed25519_spk, expires_at). Only successful
        # lookups are cached: a failed one is retried on the next tick.
        self._identity_cache: Dict[Tuple[str, str], Tuple[bytes, int]] = {}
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
        if self._thread is not None:
            self._thread.join(timeout=timeout)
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
        self._prune_identity_cache(now_i)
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
        kept: List[Tuple[WallPost, str]] = []
        for wire in values[:MAX_POSTS_PER_ZONE]:
            if not isinstance(wire, str):
                continue
            post = WallPost.parse_and_verify(wire)
            if post is None:
                continue
            if post.zone != zone:
                continue
            if post.ts > now + FUTURE_SKEW_SECONDS:
                continue
            spk = self._author_spk(post.username, zone, now)
            if spk is None or spk != post.ed25519_spk:
                continue
            kept.append((post, wire))
        if not kept:
            return 0
        return self._store.ingest_remote(zone, kept, now)

    # ------------------------------------------------------------------
    # identity
    # ------------------------------------------------------------------

    def _author_spk(self, username: str, zone: str, now: int) -> Optional[bytes]:
        key = (username, zone)
        hit = self._identity_cache.get(key)
        if hit is not None and hit[1] > now:
            return hit[0]
        spk = self._lookup_spk(username, zone)
        if spk is not None:
            self._identity_cache[key] = (spk, now + self._identity_ttl)
        else:
            self._identity_cache.pop(key, None)
        return spk

    def _lookup_spk(self, username: str, zone: str) -> Optional[bytes]:
        """Key from the newest verifying identity record for ``username``."""
        try:
            values = self._reader.query_txt_record(identity_domain(username, zone))
        except Exception:
            log.info("wall: identity lookup for %s@%s failed", username, zone)
            return None
        best: Optional[IdentityRecord] = None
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
        return bytes(best.ed25519_spk) if best is not None else None

    def _prune_identity_cache(self, now: int) -> None:
        stale = [k for k, (_, exp) in self._identity_cache.items() if exp <= now]
        for k in stale:
            del self._identity_cache[k]
