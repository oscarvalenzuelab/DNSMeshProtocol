"""Tests for signing a node release and the two checks around it."""

import datetime
import importlib
import io
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).parent.parent / "scripts"

if shutil.which("ssh-keygen") is None:
    pytest.skip("needs ssh-keygen", allow_module_level=True)

sys.path[:0] = [str(SCRIPTS), str(SCRIPTS / "release")]
signer = importlib.import_module("sign_node_release")
release_check = importlib.import_module("check_node_release")
versions = importlib.import_module("check_node_versions")
UpdateError = signer.updater.UpdateError


class Repo:
    """A clone with an origin, like the one a release is signed in."""

    def __init__(self, tmp_path, monkeypatch):
        self.root = tmp_path / "clone"
        self.key = tmp_path / "key"
        origin = tmp_path / "origin.git"
        self.sh("git", "init", "-q", "--bare", "-b", "main", origin)
        self.sh("git", "clone", "-q", origin, self.root)
        self.make_key(self.key)
        self.trust(self.key)
        self.merge("keys")
        for module in (signer, release_check, versions):
            monkeypatch.setattr(module, "ROOT", self.root)
        for module in (signer, release_check):
            monkeypatch.setattr(module, "KEYS", self.keys)
        monkeypatch.setattr(signer, "prepare", self.prepare)

    def sh(self, *args):
        author = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        if args[0] == "git":
            args = ["git", *author, "-c", "commit.gpgsign=false", *args[1:]]
        subprocess.run(args, check=True, capture_output=True)

    def git(self, *args):
        self.sh("git", "-C", self.root, *args)

    def make_key(self, path):
        self.sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path)

    @property
    def keys(self):
        return self.root / "deploy/auto-update/release-keys"

    def trust(self, key):
        self.keys.parent.mkdir(parents=True, exist_ok=True)
        public = key.with_name(f"{key.name}.pub").read_text()
        self.keys.write_text(
            f'dnsmesh-release namespaces="dnsmesh-node-release" {public}'
        )

    def merge(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        self.git("push", "-q", "origin", "HEAD:main")
        self.git("fetch", "-q", "origin")

    @property
    def path(self):
        return self.root / signer.MANIFEST

    def manifest(self):
        return json.loads(self.path.read_text())

    @staticmethod
    def prepare(version, min_version):
        item = {"url": f"https://example.com/{version}", "sha256": "a" * 64}
        return {
            "version": version,
            "min_version": min_version,
            "wheel": item,
            "lock": item,
            "image": "example/node@sha256:" + "b" * 64,
        }

    def sign(self, *args):
        signer.main([*args, "--key", str(self.key)])

    def release(self, *args):
        self.sign(*args)
        self.merge(" ".join(args))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path, monkeypatch)


class TestSigning:
    def test_numbers_go_up_and_min_version_is_kept(self, repo):
        repo.release("0.8.0", "--min-version", "0.7.5")
        assert repo.manifest()["serial"] == 1
        repo.release("0.8.1")
        assert repo.manifest()["serial"] == 2
        assert repo.manifest()["min_version"] == "0.7.5"

    def test_first_release_needs_a_min_version(self, repo):
        with pytest.raises(SystemExit):
            repo.sign("0.8.0")
        assert not repo.path.exists()

    def test_withdraw_signs_the_lower_version_before_it(self, repo):
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.release("0.8.1")
        repo.release("0.8.2")
        repo.release("--withdraw")
        assert (repo.manifest()["version"], repo.manifest()["serial"]) == ("0.8.1", 4)
        # A second time has to go further back, and not to 0.8.2 again.
        repo.release("--withdraw")
        assert (repo.manifest()["version"], repo.manifest()["serial"]) == ("0.8.0", 5)
        with pytest.raises(SystemExit, match="no signed release before"):
            repo.sign("--withdraw")

    def test_numbers_are_not_used_twice(self, repo):
        """Not when one is not merged yet, nor after main went back."""
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.sign("0.8.1")
        repo.sign("0.8.2")
        assert repo.manifest()["serial"] == 3
        repo.merge("0.8.2")
        repo.git("revert", "--no-edit", "HEAD")
        repo.git("push", "-q", "origin", "HEAD:main")
        repo.sign("0.8.3")
        assert repo.manifest()["serial"] == 4

    def test_number_of_a_pull_request_that_was_given_up(self, repo):
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.sign("0.8.1")
        repo.git("switch", "-q", "-c", "node-release-2")
        repo.git("add", "-A")
        repo.git("commit", "-q", "-m", "0.8.1")
        repo.git("push", "-q", "origin", "HEAD")
        repo.git("switch", "-q", "main")
        repo.git("branch", "-q", "-D", "node-release-2")
        repo.sign("0.8.2")
        assert repo.manifest()["serial"] == 3

    def test_branch_that_is_not_signed_has_no_say(self, repo):
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.git("switch", "-q", "-c", "somebody")
        fake = {**repo.manifest(), "serial": 10**9, "min_version": "9.9.9"}
        repo.path.write_text(json.dumps(fake))
        repo.git("commit", "-q", "-a", "-m", "fake")
        repo.git("push", "-q", "origin", "HEAD")
        repo.git("switch", "-q", "main")
        repo.sign("0.8.1")
        assert repo.manifest()["serial"] == 2
        assert repo.manifest()["min_version"] == "0.7.5"

    def test_only_on_the_newest_main(self, repo):
        repo.git("switch", "-q", "-c", "other")
        repo.git("commit", "-q", "--allow-empty", "-m", "other")
        with pytest.raises(SystemExit, match="newest main"):
            repo.sign("0.8.0", "--min-version", "0.7.5")

    def test_after_a_key_was_replaced(self, repo, tmp_path):
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.key = tmp_path / "spare"
        repo.make_key(repo.key)
        repo.trust(repo.key)
        repo.merge("the other key was stolen")
        with pytest.raises(UpdateError, match="not signed by a key"):
            release_check.check("origin/main")
        repo.release("0.8.1")
        assert repo.manifest()["serial"] == 2
        assert "unchanged" in release_check.check("origin/main")
        # 0.8.0 was signed with the stolen key, so it does not come back.
        with pytest.raises(SystemExit, match="no signed release before"):
            repo.sign("--withdraw")

    def test_min_version_of_a_withdrawn_release_still_counts(self, repo):
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.release("0.9.0", "--min-version", "0.8.0")
        repo.release("--withdraw")
        repo.sign("0.9.1")
        assert repo.manifest()["min_version"] == "0.8.0"

    def test_keys_that_are_not_on_main(self, repo, tmp_path):
        repo.key = tmp_path / "other"
        repo.make_key(repo.key)
        repo.trust(repo.key)
        with pytest.raises(SystemExit, match="not the same as on main"):
            repo.sign("0.8.0", "--min-version", "0.7.5")

    def test_tag_named_like_main(self, repo):
        repo.git("tag", "origin/main")
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.sign("0.8.1")
        assert repo.manifest()["serial"] == 2

    def test_key_that_nodes_do_not_trust_writes_nothing(self, repo, tmp_path):
        repo.key = tmp_path / "other"
        repo.make_key(repo.key)
        with pytest.raises(UpdateError, match="not signed by a key"):
            repo.sign("0.8.0", "--min-version", "0.7.5")
        assert not repo.path.exists()


class TestWheel:
    SOURCE = {"dmp/__init__.py": b"1", "dmp/a/b.py": b"2", "dmp/py.typed": b""}

    SETUP = '"dnsmesh = dmp.cli:main",'
    COMMANDS = b"[console_scripts]\ndnsmesh = dmp.cli:main\n"

    def wheel(self, **changes):
        files = {
            "dmp/__init__.py": b"1",
            "dmp/a/b.py": b"2",
            "dnsmesh-0.8.0.dist-info/METADATA": b"",
            "dnsmesh-0.8.0.dist-info/entry_points.txt": self.COMMANDS,
            **changes,
        }
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            for name, data in files.items():
                if data is not None:
                    archive.writestr(name, data)
        return out.getvalue()

    def test_same_code(self):
        signer.check_wheel(self.wheel(), "0.8.0", self.SOURCE, self.SETUP)

    @pytest.mark.parametrize(
        "name, data",
        [
            ("dmp/a/b.py", b"changed"),
            ("dmp/a/b.py", None),
            ("dmp/extra.py", b""),
            ("evil.pth", b"import os"),
            ("other/__init__.py", b""),
            (
                "dnsmesh-0.8.0.dist-info/entry_points.txt",
                COMMANDS + b"pip = dmp.cli:main\n",
            ),
            (
                "dnsmesh-0.8.0.dist-info/entry_points.txt",
                b"[console_scripts]\ndnsmesh = os:abort\n",
            ),
            (
                "dnsmesh-0.8.0.dist-info/entry_points.txt",
                b"[gui_scripts]\ndnsmesh = dmp.cli:main\n",
            ),
            ("dnsmesh-0.8.0.data/scripts/x", b""),
            ("dnsmesh-0.8.0.dist-info/../x.pth", b""),
        ],
    )
    def test_anything_else_is_refused(self, name, data):
        with pytest.raises(SystemExit):
            signer.check_wheel(
                self.wheel(**{name: data}), "0.8.0", self.SOURCE, self.SETUP
            )


class TestPullRequestCheck:
    def check(self):
        return release_check.check("origin/main")

    def test_nothing_released_yet(self, repo):
        assert "no signed release yet" in self.check()

    def test_good_release(self, repo):
        repo.sign("0.8.0", "--min-version", "0.7.5")
        assert "0.8.0 is signed well, as number 1" in self.check()
        repo.merge("release")
        assert "unchanged" in self.check()

    def test_old_signature_of_an_unchanged_file_is_fine(self, repo, monkeypatch):
        repo.release("0.8.0", "--min-version", "0.7.5")
        real = release_check.time.time
        monkeypatch.setattr(release_check.time, "time", lambda: real() + 10**7)
        assert "unchanged" in self.check()

    def test_changed_after_signing(self, repo):
        repo.sign("0.8.0", "--min-version", "0.7.5")
        repo.path.write_text(repo.path.read_text().replace("0.7.5", "0.1.0"))
        with pytest.raises(UpdateError, match="not signed by a key"):
            self.check()

    def test_signed_too_long_ago(self, repo, monkeypatch):
        repo.sign("0.8.0", "--min-version", "0.7.5")
        real = release_check.time.time
        monkeypatch.setattr(release_check.time, "time", lambda: real() + 7 * 3600)
        with pytest.raises(UpdateError, match="7.0 hours ago"):
            self.check()

    def test_number_that_is_not_higher(self, repo):
        repo.sign("0.8.0", "--min-version", "0.7.5")
        saved = {p: p.read_bytes() for p in repo.path.parent.iterdir()}
        repo.merge("one")
        repo.release("0.8.1")
        for path, data in saved.items():
            path.write_bytes(data)
        with pytest.raises(UpdateError, match="serial 1 is not higher"):
            self.check()

    def test_pull_request_cannot_bring_its_own_key(self, repo, tmp_path, monkeypatch):
        repo.key = tmp_path / "other"
        repo.make_key(repo.key)
        repo.trust(repo.key)
        monkeypatch.setattr(signer, "check_clean", lambda: None)
        repo.sign("0.8.0", "--min-version", "0.7.5")
        with pytest.raises(UpdateError, match="not signed by a key"):
            self.check()

    def test_first_key_has_to_be_merged_before_it_counts(self, repo, monkeypatch):
        repo.keys.write_text("# no keys yet\n")
        repo.merge("no keys")
        repo.trust(repo.key)
        monkeypatch.setattr(signer, "check_clean", lambda: None)
        repo.sign("0.8.0", "--min-version", "0.7.5")
        with pytest.raises(UpdateError, match="not signed by a key"):
            self.check()

    def test_half_a_release(self, repo):
        repo.sign("0.8.0", "--min-version", "0.7.5")
        data = repo.path.read_bytes()
        repo.path.unlink()
        with pytest.raises(UpdateError, match="node.json is missing"):
            self.check()
        (repo.root / "elsewhere").write_bytes(data)
        repo.path.symlink_to(repo.root / "elsewhere")
        with pytest.raises(UpdateError, match="links"):
            self.check()

    def test_cannot_be_deleted(self, repo):
        repo.release("0.8.0", "--min-version", "0.7.5")
        repo.path.unlink()
        with pytest.raises(UpdateError, match="--withdraw"):
            self.check()


class TestVersions:
    NOW = 1_800_000_000

    def problem(self, zone, running, hours):
        release = {"version": "0.8.1", "issued_at": self.NOW - hours * 3600}
        return versions.problem(zone, running, release, self.NOW)

    @pytest.mark.parametrize(
        "zone, limit", [("dmp.dnsmesh.pro", 8), ("dmp.dnsmesh.io", 36)]
    )
    def test_says_so_when_a_node_is_late(self, zone, limit):
        assert self.problem(zone, "0.8.0", limit - 1) is None
        assert "still runs 0.8.0" in self.problem(zone, "0.8.0", limit + 1)
        assert self.problem(zone, "0.8.1", limit + 1) is None
        # After a release is withdrawn, a node may be ahead.
        assert self.problem(zone, "0.8.2", limit + 1) is None

    def test_no_answer_is_never_fine(self):
        assert "does not say" in self.problem("dmp.dnsmesh.io", None, 0)

    def test_version_that_cannot_be_read_is_not_fine(self):
        assert "dev" in self.problem("dmp.dnsmesh.io", "dev", 0)

    def test_one_bad_node_fails_the_run(self, repo, monkeypatch, capsys):
        repo.release("0.8.0", "--min-version", "0.7.5")
        found = {zone: "0.8.0" for zone in versions.NODES}
        monkeypatch.setattr(versions, "running_version", found.get)
        assert versions.main() == 0
        found["dmp.dnsmesh.de"] = None
        assert versions.main() == 1
        assert "dmp.dnsmesh.de does not say" in capsys.readouterr().out


def test_node_order_matches_what_the_design_says():
    """One node first and the rest a day later, so a bad one can be stopped."""
    limits = sorted(versions.NODES.values())
    assert limits[0] < 24 < limits[1]


def test_issued_is_in_utc(repo):
    repo.sign("0.8.0", "--min-version", "0.7.5")
    issued = datetime.datetime.strptime(
        repo.manifest()["issued"] + "+0000", "%Y-%m-%dT%H:%M:%SZ%z"
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    assert abs((now - issued).total_seconds()) < 60
