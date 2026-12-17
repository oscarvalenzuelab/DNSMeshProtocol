#!/usr/bin/env python3
"""Fail when one of our nodes did not install the signed release in time.

Reads the version each node publishes in its signed heartbeat. A node that
does not answer counts as a failure, because then nobody knows.
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

import dns.exception
import dns.resolver

sys.path.insert(0, str(Path(__file__).resolve().parent / "release"))
from sign_node_release import MANIFEST, ROOT, updater  # noqa: E402

from dmp.core.heartbeat import HeartbeatRecord  # noqa: E402
from dmp.server.heartbeat_worker import heartbeat_rrset_name  # noqa: E402

# Hours after signing. Merging can take six of them, and a node looks once an hour.
# The first node has DELAY_HOURS=0 and the others wait a day.
NODES = {"dmp.dnsmesh.pro": 8, "dmp.dnsmesh.io": 36, "dmp.dnsmesh.de": 36}
TRIES = 4


def running_version(zone: str) -> str | None:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "9.9.9.9"]
    for attempt in range(TRIES):
        if attempt:
            time.sleep(15)
        try:
            answer = resolver.resolve(heartbeat_rrset_name(zone), "TXT", lifetime=10)
        except dns.exception.DNSException as exc:
            print(f"{zone}: {type(exc).__name__}")
            continue
        records = (
            HeartbeatRecord.parse_and_verify(
                b"".join(r.strings).decode("ascii", "replace")
            )
            for r in answer
        )
        good = [r for r in records if r is not None]
        if good:
            return max(good, key=lambda r: r.ts).version
        print(f"{zone}: no valid heartbeat")
    return None


def problem(zone: str, running: str | None, release: dict, now: float):
    """What is wrong with a node, or None."""
    if running is None:
        return f"{zone} does not say which version it runs"
    if not re.fullmatch(r"\d+\.\d+\.\d+", running):
        return f"{zone} runs {running!r}, which is not a release"
    hours = (now - release["issued_at"]) / 3600
    if hours <= NODES[zone]:
        return None
    if updater.version_key(running) >= updater.version_key(release["version"]):
        return None
    return (
        f"{zone} still runs {running}, {hours:.0f} hours after "
        f"{release['version']} was signed. "
        "Look at: journalctl -u dnsmesh-node-update"
    )


def main() -> int:
    path = ROOT / MANIFEST
    if not path.exists():
        print("there is no signed release yet, so nothing to compare")
        return 0
    release = updater.parse_manifest(path.read_bytes())
    failed = 0
    for zone in NODES:
        running = running_version(zone)
        found = problem(zone, running, release, time.time())
        print(found or f"{zone} runs {running}, which is fine")
        failed += found is not None
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
