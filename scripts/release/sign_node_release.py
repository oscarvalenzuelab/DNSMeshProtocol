#!/usr/bin/env python3
"""Sign a release so that nodes install it by themselves.

    scripts/release/sign_node_release.py 0.8.1
    scripts/release/sign_node_release.py --withdraw

Run it after the version is on PyPI. It writes deploy/release/node.json and
node.json.sig. Nodes see the release when those two files are merged to main.

--withdraw signs the release before the current one again. Nodes that did not
install the current one yet will then leave it alone. Nodes that did keep it.

Needs Docker with buildx (logged in to Docker Hub, able to build arm64), and
the signing key. See docs/design/node-auto-update.md for why the image is
built here and not in CI.
"""

from __future__ import annotations

import argparse
import configparser
import datetime
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "deploy/release/node.json"
KEYS = ROOT / "deploy/auto-update/release-keys"
LOCK = "requirements-node.lock"
REPO = "oscarvalenzuelab/DNSMeshProtocol"
IMAGE = "ovalenzuela/dnsmesh-node"
# Not just origin/main, because a tag could have that name too.
MAIN = "refs/remotes/origin/main"


def load_updater():
    """The program nodes run, so both sides read a release the same way."""
    path = str(ROOT / "deploy/auto-update/dnsmesh-node-update")
    loader = importlib.machinery.SourceFileLoader("node_update", path)
    spec = importlib.util.spec_from_loader("node_update", loader)
    module = importlib.util.module_from_spec(spec)
    write, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    loader.exec_module(module)
    sys.dont_write_bytecode = write
    return module


updater = load_updater()


def run(*args: str, **kwargs) -> bytes:
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


def git(*args: str) -> bytes:
    return run("git", "-C", str(ROOT), *args)


def download(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


# ---- what is released now --------------------------------------------------


def released(commit: str) -> dict | None:
    """The release file at a commit, if there is one that can be read.

    Says nothing about who signed it: the key may have been replaced since.
    """
    try:
        found = json.loads(git("show", f"{commit}:{MANIFEST}"))
        updater.version_key(found["version"]), updater.version_key(found["min_version"])
        return found if isinstance(found["serial"], int) else None
    except (subprocess.CalledProcessError, ValueError, KeyError, TypeError):
        return None


def is_signed(commit: str) -> bool:
    """Signed with a key that nodes trust today."""
    try:
        data = git("show", f"{commit}:{MANIFEST}")
        updater.check_signature(data, git("show", f"{commit}:{MANIFEST}.sig"), KEYS)
        updater.parse_manifest(data)
        return True
    except (subprocess.CalledProcessError, updater.UpdateError):
        return False


def check_clean() -> None:
    """This program and the keys have to be the ones on main."""
    if git("rev-parse", "HEAD") != git("rev-parse", MAIN):
        raise SystemExit("run this on the newest main: git switch main && git pull")
    files = ["scripts/release/sign_node_release.py", "deploy/auto-update"]
    changed = git("diff", "--name-only", "HEAD", "--", *files).decode().split()
    if changed:
        raise SystemExit(f"not the same as on main: {', '.join(changed)}")


def commits_with_release(*where: str) -> list[str]:
    return git("log", "--format=%H", *where, "--", MANIFEST).decode().split()


def merged_releases() -> list[dict]:
    return [found for c in commits_with_release(MAIN) if (found := released(c))]


def highest_serial() -> int:
    """Also counts releases that were signed and never merged, on any branch.

    Anybody who can push a branch can put a number there, so those only count
    with a good signature.
    """
    serials = [release["serial"] for release in merged_releases()]
    for commit in commits_with_release("--all", "--reflog"):
        found = released(commit)
        if found and found["serial"] not in serials and is_signed(commit):
            serials.append(found["serial"])
    if (ROOT / MANIFEST).exists():
        serials.append(json.loads((ROOT / MANIFEST).read_text())["serial"])
    return max([0, *serials])


def release_before(current: dict) -> dict:
    """The newest earlier release of a lower version."""
    for commit in commits_with_release(MAIN):
        found = released(commit)
        lower = found and updater.version_key(found["version"]) < updater.version_key(
            current["version"]
        )
        if lower and is_signed(commit):
            return found
    raise SystemExit(f"there is no signed release before {current['version']}")


# ---- checking and building -------------------------------------------------


def source_files(archive: bytes) -> dict[str, bytes]:
    """Every file of the dmp package in a `git archive` of the tag."""
    out = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            if member.name.startswith("dmp/") and not member.isdir():
                if not member.isfile():
                    raise SystemExit(f"{member.name} in the tag is not a plain file")
                out[member.name] = tar.extractfile(member).read()
    return out


def check_commands(entry_points: str, setup: str) -> None:
    """pip makes a program for each of these, so they have to be ours."""
    found = configparser.ConfigParser(delimiters=("=",), interpolation=None)
    found.optionxform = str
    found.read_string(entry_points)
    for section in found.sections():
        for name, target in found[section].items():
            if section != "console_scripts" or f'"{name} = {target}"' not in setup:
                raise SystemExit(f"the wheel has an unexpected command: {name}")


def check_wheel(
    data: bytes, version: str, source: dict[str, bytes], setup: str
) -> None:
    """The wheel may only hold the code in the tag, and has to hold all of it."""
    info = f"dnsmesh-{version}.dist-info/"
    code = {}
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        names = wheel.namelist()
        if len(names) != len(set(names)):
            raise SystemExit("the wheel has the same file twice")
        for name in names:
            if name.startswith("dmp/") and ".." not in name.split("/"):
                code[name] = wheel.read(name)
            elif not name.startswith(info) or ".." in name.split("/"):
                # A .pth file or a .data folder here would run or land anywhere.
                raise SystemExit(f"the wheel has an unexpected file: {name}")
            elif name == f"{info}entry_points.txt":
                check_commands(wheel.read(name).decode(), setup)
    for name, content in code.items():
        if source.get(name) != content:
            raise SystemExit(f"{name} in the wheel is not the one in the tag")
    missing = [n for n in source if n.endswith(".py") and n not in code]
    if missing:
        raise SystemExit(f"the wheel is missing {', '.join(missing[:5])}")


def find_wheel(version: str, source: dict[str, bytes], setup: str) -> dict[str, str]:
    found = json.loads(download(f"https://pypi.org/pypi/dnsmesh/{version}/json"))
    name = f"dnsmesh-{version}-py3-none-any.whl"
    urls = [f["url"] for f in found["urls"] if f["filename"] == name]
    if len(urls) != 1:
        raise SystemExit(f"{name} is not on PyPI")
    data = download(urls[0])
    check_wheel(data, version, source, setup)
    return {"url": urls[0], "sha256": hashlib.sha256(data).hexdigest()}


def build_image(archive: bytes, version: str, commit: str) -> str:
    tag = f"{IMAGE}:{version}-node"
    with tempfile.TemporaryDirectory() as tmp:
        tree, result = Path(tmp) / "tree", Path(tmp) / "result.json"
        tree.mkdir()
        run("tar", "-x", "-C", str(tree), input=archive)
        subprocess.run(
            ["docker", "buildx", "build", "--pull", "--no-cache", "--push"]
            + ["--platform", "linux/amd64,linux/arm64", "--tag", tag]
            + ["--build-arg", f"DMP_VERSION={version}"]
            + ["--build-arg", f"DMP_REVISION={commit}"]
            + ["--metadata-file", str(result), str(tree)],
            check=True,
        )
        digest = json.loads(result.read_text())["containerimage.digest"]
    return f"{IMAGE}@{digest}"


def check_tag(version: str) -> str:
    """The commit of the release, after checking it is what everybody sees."""
    tag = f"sdk-v{version}"
    commit = git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    commit = commit.decode().strip()
    remote = git("ls-remote", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}")
    if commit not in remote.decode():
        raise SystemExit(f"{tag} on GitHub is not the one here")
    try:
        git("merge-base", "--is-ancestor", commit, MAIN)
    except subprocess.CalledProcessError:
        raise SystemExit(f"{tag} is not on main") from None
    setup = git("show", f"{commit}:setup.py").decode()
    if f'\n    version="{version}",\n' not in setup:
        raise SystemExit(f"setup.py in {tag} has another version")
    return commit


def prepare(version: str, min_version: str) -> dict:
    commit = check_tag(version)
    archive = git("archive", "--format=tar", commit)
    lock = git("show", f"{commit}:{LOCK}")
    print(f"{version} is {commit}")
    setup = git("show", f"{commit}:setup.py").decode()
    wheel = find_wheel(version, source_files(archive), setup)
    print("the wheel on PyPI has exactly the code in the tag")
    url = f"https://raw.githubusercontent.com/{REPO}/{commit}/{LOCK}"
    if download(url) != lock:
        raise SystemExit(f"{url} is not the lockfile in the tag")
    return {
        "version": version,
        "min_version": min_version,
        "wheel": wheel,
        "lock": {"url": url, "sha256": hashlib.sha256(lock).hexdigest()},
        "image": build_image(archive, version, commit),
    }


# ---- signing ---------------------------------------------------------------


def sign(release: dict, serial: int, key: Path) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    signed = {
        "serial": serial,
        "version": release["version"],
        "min_version": release["min_version"],
        "issued": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "wheel": release["wheel"],
        "lock": release["lock"],
        "image": release["image"],
    }
    data = (json.dumps(signed, indent=2) + "\n").encode()
    updater.parse_manifest(data)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "node.json"
        path.write_bytes(data)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-n", updater.NAMESPACE]
            + ["-f", str(key), str(path)],
            check=True,
        )
        signature = path.with_name("node.json.sig").read_bytes()
    # With the keys that nodes have, so a wrong key is noticed here.
    updater.check_signature(data, signature, KEYS)
    target = ROOT / MANIFEST
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.with_name("node.json.sig").write_bytes(signature)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Sign a release for nodes.")
    parser.add_argument("version", nargs="?", help="for example 0.8.1")
    parser.add_argument("--withdraw", action="store_true")
    parser.add_argument(
        "--min-version",
        help="older nodes have to be updated by hand (default: as the last release)",
    )
    parser.add_argument(
        "--key", type=Path, default=Path("~/.ssh/dnsmesh-release").expanduser()
    )
    args = parser.parse_args(argv)
    if bool(args.version) == args.withdraw:
        parser.error("give a version, or --withdraw")
    if not args.key.is_file():
        parser.error(f"there is no key at {args.key}")

    git("fetch", "--quiet", "origin", "+refs/heads/*:refs/remotes/origin/*")
    check_clean()
    current = released(MAIN)
    serial = highest_serial() + 1
    if args.withdraw:
        if not current:
            raise SystemExit("nothing was released yet")
        release = release_before(current)
        what = f"Withdraw node release {current['version']}"
    else:
        if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
            parser.error("the version has to look like 0.8.1")
        # The highest, so a release that was withdrawn still counts.
        min_version = args.min_version or max(
            (release["min_version"] for release in merged_releases()),
            key=updater.version_key,
            default=None,
        )
        if not min_version:
            parser.error("the first release needs --min-version")
        release = prepare(args.version, min_version)
        what = f"Release {args.version} to nodes"
    sign(release, serial, args.key)
    print(f"\nSigned {release['version']} as number {serial}.")
    print(f"Nodes older than {release['min_version']} have to be updated by hand.")
    print("Merge it within six hours, because nodes count from now:")
    print(f"  git switch -c node-release-{serial}")
    print(f"  git add {MANIFEST} {MANIFEST}.sig")
    print(f"  git commit -m '{what}' && git push -u origin HEAD")


if __name__ == "__main__":
    try:
        main()
    except updater.UpdateError as exc:
        sys.exit(f"error: {exc}")
