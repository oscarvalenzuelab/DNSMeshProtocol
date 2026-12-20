"""Who may post to the public wall, and the limits on posting."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

from dmp.core.wall import MAX_CHARS_HARD

log = logging.getLogger(__name__)

_POSTING_MODES = ("everyone", "list", "nobody")


def _int_var(
    env: Mapping[str, str],
    name: str,
    default: int,
    minimum: int,
    maximum: Optional[int] = None,
) -> int:
    raw = env.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from None
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be at most {maximum}, got {value}")
    return value


@dataclass(frozen=True)
class WallPolicy:
    posting: str = "everyone"
    posters: frozenset = frozenset()
    max_chars: int = 280
    daily_limit: int = 20
    max_age_seconds: int = 2592000
    feed_size: int = 50

    def __post_init__(self) -> None:
        # Peers drop any post longer than MAX_CHARS_HARD, so a higher
        # local limit would accept posts that never federate.
        if not 1 <= self.max_chars <= MAX_CHARS_HARD:
            raise ValueError(
                f"wall max_chars must be between 1 and {MAX_CHARS_HARD}, "
                f"got {self.max_chars}"
            )

    def may_post(self, username: str) -> bool:
        if self.posting == "everyone":
            return True
        if self.posting == "list":
            return username.lower() in self.posters
        return False

    @classmethod
    def from_env(cls, environ: Mapping[str, str]) -> "WallPolicy":
        posting = (environ.get("DMP_WALL_POSTING") or "everyone").strip().lower()
        if posting not in _POSTING_MODES:
            raise ValueError(
                f"DMP_WALL_POSTING must be one of {', '.join(_POSTING_MODES)}, "
                f"got {posting!r}"
            )
        posters = frozenset(
            p.strip().lower()
            for p in (environ.get("DMP_WALL_POSTERS") or "").split(",")
            if p.strip()
        )
        if posting == "list" and not posters:
            log.warning(
                "DMP_WALL_POSTING=list but DMP_WALL_POSTERS is empty: nobody can post"
            )
        return cls(
            posting=posting,
            posters=posters,
            max_chars=_int_var(
                environ, "DMP_WALL_MAX_CHARS", 280, 1, maximum=MAX_CHARS_HARD
            ),
            daily_limit=_int_var(environ, "DMP_WALL_DAILY_LIMIT", 20, 0),
            max_age_seconds=_int_var(environ, "DMP_WALL_MAX_AGE_SECONDS", 2592000, 1),
            feed_size=_int_var(environ, "DMP_WALL_FEED_SIZE", 50, 1),
        )

    def public_dict(
        self, username: Optional[str], used_today: Optional[int]
    ) -> Dict[str, Any]:
        allowed: Optional[bool] = None
        remaining: Optional[int] = None
        if username is not None:
            allowed = self.may_post(username)
            remaining = max(0, self.daily_limit - (used_today or 0))
        return {
            "posting": self.posting,
            "allowed": allowed,
            "max_chars": self.max_chars,
            "daily_limit": self.daily_limit,
            "remaining": remaining,
            "max_age_seconds": self.max_age_seconds,
            "feed_size": self.feed_size,
        }
