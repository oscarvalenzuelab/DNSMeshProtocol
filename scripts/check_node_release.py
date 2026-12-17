#!/usr/bin/env python3
"""Check deploy/release/node.json in a pull request before it reaches nodes.

    scripts/check_node_release.py origin/main

The signature has to be good. When the file changed, its number has to be
higher than on the base branch and it has to be signed less than six hours ago,
because nodes count their waiting time from then.

The keys are read from the base branch, so a pull request can not bring its own.
It could still change this check, so look at what else it changes. Nodes check
the signature themselves, with the keys they already have.
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "release"))
from sign_node_release import KEYS, MANIFEST, ROOT, git, updater  # noqa: E402

MAX_AGE = 6 * 3600


def at(commit: str, path: str) -> bytes | None:
    if not git("ls-tree", "--name-only", commit, "--", path).strip():
        return None
    return git("show", f"{commit}:{path}")


def check(base: str) -> str:
    path = ROOT / MANIFEST
    signature_path = path.with_name("node.json.sig")
    old = at(base, MANIFEST)
    if path.is_symlink() or signature_path.is_symlink():
        raise updater.UpdateError("node.json and node.json.sig can not be links")
    if not path.exists():
        if old is not None:
            raise updater.UpdateError(
                "node.json can not be removed. Use sign_node_release.py --withdraw"
            )
        if signature_path.exists():
            raise updater.UpdateError("node.json is missing")
        return "there is no signed release yet"
    data = path.read_bytes()
    if not signature_path.exists():
        raise updater.UpdateError("node.json.sig is missing")

    keys = at(base, str(KEYS.relative_to(ROOT))) or b""
    with tempfile.NamedTemporaryFile() as trusted:
        trusted.write(keys)
        trusted.flush()
        updater.check_signature(data, signature_path.read_bytes(), Path(trusted.name))
    new = updater.parse_manifest(data)
    if data == old:
        return f"node.json is unchanged ({new['version']}) and its signature is good"

    if old is not None and new["serial"] <= updater.parse_manifest(old)["serial"]:
        raise updater.UpdateError(
            f"serial {new['serial']} is not higher than on {base}. Sign it again"
        )
    age = time.time() - new["issued_at"]
    if not -300 <= age <= MAX_AGE:
        raise updater.UpdateError(
            f"it was signed {age / 3600:.1f} hours ago, and six is the most. "
            "Sign it again"
        )
    return f"{new['version']} is signed well, as number {new['serial']}"


if __name__ == "__main__":
    try:
        print(check(sys.argv[1]))
    except updater.UpdateError as exc:
        sys.exit(f"error: {exc}")
