"""Client-side per-node bearer token storage (M5.5 phase 4).

The node side of M5.5 issues per-user publish tokens via the
``/v1/registration/*`` endpoints. This module is the *client* side
of that contract: a tiny on-disk store under ``~/.dmp/tokens/`` that
remembers which token to send to which node, plus helpers so the
existing ``_HttpWriter`` can auto-attach the right bearer header
without every CLI command having to wire it explicitly.

Design anchor: ``docs/design/multi-tenant-auth.md`` (§ "Client-side
onboarding").

One file per node hostname, mode 0600, in the directory
:func:`tokens_home` picks. Files are JSON so an operator
eyeballing them can read the subject/expiry without launching a
tool. The raw token material is stored in plaintext — if an
attacker has read access to ``$HOME`` we have bigger problems than
token exfiltration, and encrypting at rest would require a passphrase
prompt on every publish which breaks the unattended flows (cron
jobs, scripted sends) we want to keep working.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Iterable, Iterator, Optional
from urllib.parse import urlsplit


def tokens_home() -> Path:
    """Resolve the tokens directory.

    ``DMP_TOKENS_HOME`` wins. Otherwise the tokens sit beside the config:
    ``$DMP_CONFIG_HOME/tokens``, or ``~/.dmp/tokens`` when neither is set.
    """
    env = os.environ.get("DMP_TOKENS_HOME", "").strip()
    if env:
        return Path(env).expanduser()
    config_home = os.environ.get("DMP_CONFIG_HOME")
    if config_home:
        # Taken as it is, the way the CLI finds config.yaml in it.
        return Path(config_home) / "tokens"
    return _default_tokens_home()


def _default_tokens_home() -> Path:
    return Path.home() / ".dmp" / "tokens"


# Limit filename characters to ASCII letters / digits / a small
# punctuation set so a malicious / typo'd hostname can't traverse
# out of the tokens dir.
_SAFE_HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.\-]{0,252}[a-z0-9])?$")


def _sanitize_hostname(hostname: str) -> str:
    """Lowercase, strip trailing dot, and verify against ASCII shape.

    Raises ``ValueError`` on anything that doesn't look like a plain
    DNS hostname. Matches the server's canonicalization (ASCII-only,
    no IDN for v1).
    """
    if not isinstance(hostname, str):
        raise ValueError("hostname must be a string")
    h = hostname.strip().strip(".").lower()
    if not h or not _SAFE_HOSTNAME_RE.match(h):
        raise ValueError(f"refusing unsafe token-dir filename: {hostname!r}")
    return h


def host_from_endpoint(endpoint: str) -> Optional[str]:
    """Extract a token-key hostname from a node HTTP endpoint URL.

    Returns ``None`` when the URL is malformed. Used by the
    ``_HttpWriter`` auto-attach path: caller passes the full
    endpoint URL, we reduce it to the hostname.
    """
    # The HTTP client ends the host at a backslash and urlsplit does not, so
    # the two would disagree on which server this is.
    if not isinstance(endpoint, str) or "\\" in endpoint:
        return None
    try:
        parsed = urlsplit(endpoint if "://" in endpoint else f"http://{endpoint}")
    except ValueError:
        return None
    host = parsed.hostname
    if not host:
        return None
    try:
        return _sanitize_hostname(host)
    except ValueError:
        return None


def origin_of(endpoint: str) -> Optional[str]:
    """Scheme, host and port of an endpoint URL, or ``None``.

    A link to another address is stored and matched as this, so a token that
    was cleared for ``https://a.example`` is not sent to ``http://a.example``
    or to another port on it.
    """
    host = host_from_endpoint(endpoint)
    if host is None or "://" not in endpoint:
        return None
    try:
        parsed = urlsplit(endpoint)
        port = parsed.port or {"https": 443, "http": 80}.get(parsed.scheme)
    except ValueError:
        return None
    return f"{parsed.scheme}://{host}:{port}" if port else None


# What reading a damaged token file can raise. ValueError covers bad JSON and
# bad UTF-8. One bad file must not stop publishing with the others.
_UNREADABLE = (OSError, ValueError, RecursionError)


def _path_for(hostname: str) -> Path:
    safe = _sanitize_hostname(hostname)
    return tokens_home() / f"{safe}.json"


def save_token(
    hostname: str,
    *,
    token: str,
    subject: str,
    expires_at: Optional[int] = None,
    registered_spk: Optional[str] = None,
    endpoints: Iterable[str] = (),
) -> Path:
    """Persist a token for ``hostname``. Mode 0600, atomic write.

    Overwrites any existing file for the same hostname.

    ``endpoints`` are URLs of other addresses of the same node. The token is
    sent to them too, so the caller must have checked that they are that node.
    """
    target = _path_for(hostname)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Tighten the parent dir mode if we just created it; don't
    # reset for existing ones (may be shared with other config).
    if (target.parent.stat().st_mode & 0o777) & 0o077:
        try:
            target.parent.chmod(0o700)
        except OSError:
            pass  # best-effort; caller sees the token write succeed or fail

    body = {
        "version": 1,
        "node": hostname,
        "subject": subject,
        "token": token,
        "expires_at": expires_at,
        "registered_spk": registered_spk,
        "saved_at": int(time.time()),
        "endpoints": sorted({o for e in endpoints if (o := origin_of(e))}),
    }
    tmp = target.with_suffix(".json.tmp")
    # Open the tmp file with mode 0600 from the very first syscall
    # (os.open+O_CREAT honors the `mode` arg, unlike plain open()
    # which honors the process umask). Under a normal umask 022,
    # `open("w")` would create 0644 and only later chmod down —
    # a brief window during which another local user could read
    # the bearer. Using O_CREAT|O_EXCL also refuses to stomp on an
    # existing tmp left over from a prior crashed write.
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_TRUNC
    # O_EXCL fails if tmp exists (e.g. previous crash). Clear it so
    # the atomic write still goes through.
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f, indent=2)
    except Exception:
        # Don't leave a partial write around on failure.
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, target)
    return target


def load_token(hostname: str) -> Optional[dict]:
    """Return the saved token record for ``hostname``, or ``None``.

    Silently ignores malformed files (returns ``None``) rather than
    raising — the auto-attach path must not break every publish just
    because one token file got corrupted.
    """
    try:
        safe = _sanitize_hostname(hostname)
    except ValueError:
        return None
    path = tokens_home() / f"{safe}.json"
    if not path.exists():
        return None
    try:
        with open(path, encoding="utf-8") as f:
            body = json.load(f)
    except _UNREADABLE:
        return None
    if not isinstance(body, dict) or "token" not in body:
        return None
    return body


def delete_token(hostname: str) -> bool:
    """Remove the saved token for ``hostname`` if it exists."""
    try:
        path = _path_for(hostname)
    except ValueError:
        return False
    if not path.exists():
        return False
    try:
        path.unlink()
    except OSError:
        return False
    return True


def list_tokens() -> Iterator[dict]:
    """Yield every saved token record under the tokens home."""
    home = tokens_home()
    if not home.exists():
        return
    for path in sorted(home.glob("*.json")):
        try:
            with open(path, encoding="utf-8") as f:
                body = json.load(f)
        except _UNREADABLE:
            continue
        if isinstance(body, dict) and "token" in body:
            yield body


def _records_for(endpoint: str) -> list[dict]:
    """Saved records that may be sent to ``endpoint``, best one first."""
    origin = origin_of(endpoint)
    if origin is None:
        return []

    def saved_at(body: dict) -> float:
        value = body.get("saved_at")
        return value if isinstance(value, (int, float)) else 0

    linked = [
        body
        for body in list_tokens()
        if isinstance(body.get("endpoints"), list) and origin in body["endpoints"]
    ]
    linked.sort(key=saved_at, reverse=True)
    host = host_from_endpoint(endpoint)
    direct = load_token(host) if host else None
    if direct is None:
        return linked
    # Registering the same subject again revokes its token before, so a newer
    # link for it goes first. Another subject's token never replaces this one.
    newer = [
        body
        for body in linked
        if body.get("subject") == direct.get("subject")
        and saved_at(body) > saved_at(direct)
    ]
    return newer + [direct]


def _is_expired(body: dict) -> bool:
    """Whether the token is past its expiry, allowing for clock skew.

    Sending a token that is long expired is a guaranteed 401. A client whose
    clock is a few seconds fast must not refuse a valid one, though, so inside
    five minutes the server decides. No ``expires_at`` means it never expires.
    """
    exp = body.get("expires_at")
    if not isinstance(exp, (int, float)) or exp <= 0:
        return False
    return time.time() >= exp + 300


def bearer_for_endpoint(endpoint: str) -> Optional[str]:
    """Look up the token material for an endpoint URL.

    Used by the ``_HttpWriter`` auto-attach path. Finds a token registered at
    this host, or one registered at another address of the same node (see
    ``endpoints`` in :func:`save_token`).

    Returns ``None`` when there is none to send. :func:`why_no_bearer` says
    why.
    """
    for body in _records_for(endpoint):
        token = body.get("token")
        if isinstance(token, str) and token and not _is_expired(body):
            return token
    return None


def register_command(endpoint: str) -> str:
    """The command that gets a token for the node at ``endpoint``."""
    parsed = urlsplit(endpoint)
    # Without any user:password part.
    command = f"dnsmesh register --node {parsed.netloc.rpartition('@')[2]}"
    return f"{command} --scheme http" if parsed.scheme == "http" else command


def why_no_bearer(endpoint: str) -> str:
    """Explain, for the user, why no token was sent to ``endpoint``."""
    host = host_from_endpoint(endpoint)
    if host is None or origin_of(endpoint) is None:
        # Not shown, because it could hold a password.
        return "no token was sent: the endpoint in your config is not a usable address"
    register = register_command(endpoint)
    again = f"Run `{register}` to get one."
    if any(_is_expired(body) for body in _records_for(endpoint)):
        return f"no token was sent: the saved token for {host} has expired. {again}"
    home = tokens_home()
    message = f"no token was sent: there is none for {host} in {home}"
    # File names, not file contents, which could hold anything.
    others = sorted(path.stem for path in home.glob("*.json"))
    if others:
        message += f" (saved tokens are for: {', '.join(others)})"
    # Older versions ignored DMP_CONFIG_HOME when they saved a token. With
    # DMP_TOKENS_HOME set they did not, so a file there is somebody else's.
    old = _default_tokens_home() / f"{host}.json"
    chosen = os.environ.get("DMP_TOKENS_HOME", "").strip()
    if not chosen and old.parent != home and old.exists():
        return f"{message}. There is one in {old}: move it to {home}, or run `{register}` again."
    return f"{message}. {again}"
