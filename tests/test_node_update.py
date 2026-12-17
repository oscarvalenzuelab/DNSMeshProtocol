"""Tests for deploy/auto-update/dnsmesh-node-update.

The node itself is faked here. tests/auto_update_e2e.py does real updates.
"""

import datetime
import hashlib
import importlib.machinery
import importlib.util
import json
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from dmp.network.memory import InMemoryDNSStore
from dmp.server.dns_server import DMPDnsServer

PROGRAM = Path(__file__).parent.parent / "deploy/auto-update/dnsmesh-node-update"

if shutil.which("ssh-keygen") is None:
    pytest.skip("needs ssh-keygen", allow_module_level=True)


def load():
    loader = importlib.machinery.SourceFileLoader("node_update", str(PROGRAM))
    spec = importlib.util.spec_from_loader("node_update", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


nu = load()

BREAKS_DATABASE = "upgrades the database and dies"


class PowerCut(BaseException):
    """Nothing catches this, like a real one."""


class Clock:
    """Time that only passes when somebody sleeps."""

    def __init__(self):
        self.seconds = 1_800_000_000.0

    def time(self):
        return self.seconds

    monotonic = time

    def sleep(self, seconds):
        self.seconds += seconds


class FakeNode:
    """A node with one database. Versions misbehave the way `faults` says."""

    def __init__(self, root: Path, clock: Clock):
        self.root = root
        self.clock = clock
        self.data = root / "data"
        self.data.mkdir()
        self.target = "0.8.0"
        self.running = None
        self.born = 0.0
        self.starts = 0
        self.faults = {}
        self.codes = {}  # version -> {"udp": rcode, "tcp": rcode}
        self.cut_after = None
        self.calls = []
        self.cleaned = None
        with sqlite3.connect(self.data / "dmp.db") as conn:
            conn.execute("CREATE TABLE records (value)")
            conn.execute("INSERT INTO records VALUES ('from before')")
        conn.close()
        self.start()
        self.calls.clear()

    def _call(self, name):
        self.calls.append(name)
        if len(self.calls) == self.cut_after:
            self.running = None
            raise PowerCut

    def version_of(self, target):
        return target

    def current(self):
        return self.target

    def prepare(self, release):
        self._call("prepare")
        return release["version"]

    def stop(self):
        self.running = None
        self._call("stop")

    def switch(self, target):
        self.target = target
        self._call("switch")

    def start(self):
        self.starts += 1
        self.running = self.target
        self.born = self.clock.monotonic()
        conn = sqlite3.connect(self.data / "dmp.db")
        if self.fault() == BREAKS_DATABASE:
            conn.execute("PRAGMA user_version = 2")
            conn.execute("DELETE FROM records")
            conn.commit()
        elif conn.execute("PRAGMA user_version").fetchone()[0] > 1:
            self.running = None  # Refuses a newer database.
        conn.close()
        self._call("start")

    def fault(self):
        return self.faults.get(self.target)

    def age(self):
        return self.clock.monotonic() - self.born

    def process(self):
        if self.running is None or self.fault() in ("does not start", BREAKS_DATABASE):
            return None
        if self.fault() == "restarts" and self.age() > 40:
            return f"restarted {self.starts}"
        return f"process {self.starts}"

    def answers_http(self):
        if self.process() is None or self.fault() == "never answers":
            return False
        return not (self.fault() == "stops answering" and self.age() > 40)

    def code(self, transport):
        return self.codes.get(self.target, {"udp": 0, "tcp": 0})[transport]

    def node_env(self):
        return {"DMP_DOMAIN": "example.com"}

    def addresses(self):
        return ("127.0.0.1", 1, "127.0.0.1", 2)

    def data_dirs(self):
        return [self.data]

    def clean(self, keep):
        self.cleaned = keep

    def values(self):
        conn = sqlite3.connect(self.data / "dmp.db")
        rows = [row[0] for row in conn.execute("SELECT value FROM records")]
        conn.close()
        return rows


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    folder = tmp_path_factory.mktemp("keys")
    for name in ("daily", "spare", "stranger"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", folder / name],
            check=True,
        )
    return folder


class World:
    def __init__(self, tmp_path, keys, monkeypatch):
        self.keys = keys
        self.web = tmp_path / "web"
        self.web.mkdir()
        self.state_dir = tmp_path / "state"
        self.state_dir.mkdir()
        self.trusted = tmp_path / "update-keys"
        self.trusted.write_text(
            "".join(
                'dnsmesh-release namespaces="dnsmesh-node-release" '
                + (keys / f"{name}.pub").read_text()
                for name in ("daily", "spare")
            )
        )
        self.settings = {
            "ENABLED": "1",
            "KIND": "native",
            "DELAY_HOURS": "24",
            "MANIFEST_URL": (self.web / "node.json").as_uri(),
        }
        self.clock = Clock()
        self.node = FakeNode(tmp_path, self.clock)
        monkeypatch.setattr(nu, "time", self.clock)
        monkeypatch.setattr(nu, "MIN_FREE_BYTES", 0)
        monkeypatch.setattr(nu, "http_ok", lambda *a: self.node.answers_http())
        monkeypatch.setattr(nu, "ask_udp", lambda *a: self.node.code("udp"))
        monkeypatch.setattr(nu, "ask_tcp", lambda *a: self.node.code("tcp"))
        self.publish()

    def publish(self, key="daily", hours_ago=48, namespace=nu.NAMESPACE, **fields):
        when = datetime.datetime.fromtimestamp(
            self.clock.time() - hours_ago * 3600, datetime.timezone.utc
        )
        item = {"url": "https://example.com/x", "sha256": "0" * 64}
        release = {
            "serial": 5,
            "version": "0.8.1",
            "min_version": "0.7.5",
            "issued": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "wheel": item,
            "lock": item,
            "image": "example/dnsmesh-node@sha256:" + "0" * 64,
            **fields,
        }
        path = self.web / "node.json"
        path.write_text(json.dumps(release))
        path.with_name("node.json.sig").unlink(missing_ok=True)
        subprocess.run(
            ["ssh-keygen", "-q", "-Y", "sign", "-n", namespace]
            + ["-f", self.keys / key, path],
            check=True,
            capture_output=True,
        )

    def run(self, now=False, check=False):
        updater = nu.Updater(self.settings, self.trusted, self.state_dir)
        updater.node = self.node
        return updater.main(now, check)

    def state(self):
        return json.loads((self.state_dir / "state.json").read_text())

    def in_progress(self):
        return (self.state_dir / "in-progress.json").exists()

    def assert_untouched(self):
        assert self.node.calls == []
        assert self.node.running == "0.8.0"


@pytest.fixture
def world(tmp_path, keys, monkeypatch):
    return World(tmp_path, keys, monkeypatch)


class TestUpdate:
    def test_installs_a_new_release(self, world):
        assert world.run() == 0
        assert world.node.running == "0.8.1"
        assert world.node.values() == ["from before"]
        assert world.node.calls == ["prepare", "stop", "switch", "start"]
        assert world.node.age() >= nu.WATCH_SECONDS
        assert world.node.cleaned == {"0.8.0", "0.8.1"}
        assert world.state()["last"]["result"] == "updated from 0.8.0 to 0.8.1"
        assert not world.in_progress()
        assert not (world.state_dir / "backup").exists()

    def test_spare_key_works_too(self, world):
        world.publish(key="spare")
        assert world.run() == 0
        assert world.node.running == "0.8.1"


class TestSignature:
    def test_unknown_key(self, world):
        world.publish(key="stranger")
        with pytest.raises(nu.UpdateError, match="not signed by a key"):
            world.run()
        world.assert_untouched()

    def test_signature_made_for_something_else(self, world):
        world.publish(namespace="git")
        with pytest.raises(nu.UpdateError, match="not signed by a key"):
            world.run()
        world.assert_untouched()

    def test_changed_file(self, world):
        path = world.web / "node.json"
        path.write_text(path.read_text().replace("0.8.1", "0.8.2"))
        with pytest.raises(nu.UpdateError, match="not signed by a key"):
            world.run()
        world.assert_untouched()

    def test_missing_signature(self, world):
        (world.web / "node.json.sig").unlink()
        with pytest.raises(nu.UpdateError, match="cannot download"):
            world.run()
        world.assert_untouched()

    def test_no_trusted_keys(self, world):
        world.trusted.unlink()
        with pytest.raises(nu.UpdateError, match="no trusted keys"):
            world.run()
        world.assert_untouched()

    def test_download_with_another_hash(self, tmp_path):
        path = tmp_path / "wheel"
        path.write_bytes(b"right")
        item = {"url": path.as_uri(), "sha256": hashlib.sha256(b"right").hexdigest()}
        assert nu.fetch_hashed(item, 100) == b"right"
        path.write_bytes(b"wrong")
        with pytest.raises(nu.UpdateError, match="signed hash"):
            nu.fetch_hashed(item, 100)


class TestReasonsToWait:
    def test_turned_off(self, world, capsys):
        world.settings["ENABLED"] = "0"
        assert world.run() == 0
        world.assert_untouched()
        assert "turned off" in capsys.readouterr().out

    @pytest.mark.parametrize("version", ["0.8.0", "0.7.9"])
    def test_not_newer(self, world, capsys, version):
        world.publish(version=version)
        assert world.run() == 0
        world.assert_untouched()
        assert "up to date" in capsys.readouterr().out

    def test_compares_numbers_and_not_text(self, world):
        world.publish(version="0.10.0")
        assert world.run() == 0
        assert world.node.running == "0.10.0"

    def test_too_old_to_go_straight_there(self, world, capsys):
        world.publish(version="0.9.1", min_version="0.9.0")
        assert world.run(now=True) == 0
        world.assert_untouched()
        assert "by hand" in capsys.readouterr().out

    def test_too_early(self, world, capsys):
        world.publish(hours_ago=23)
        assert world.run() == 0
        world.assert_untouched()
        assert "in 1.0 hours" in capsys.readouterr().out
        world.clock.sleep(3601)
        assert world.run() == 0
        assert world.node.running == "0.8.1"

    def test_now_does_not_wait(self, world):
        world.settings["ENABLED"] = "0"
        world.publish(hours_ago=0)
        assert world.run(now=True) == 0
        assert world.node.running == "0.8.1"

    def test_withdrawn_release_cannot_be_played_back(self, world, capsys):
        world.publish(serial=6, version="0.8.0")
        world.run()
        world.publish(serial=5, version="0.8.1")
        assert world.run(now=True) == 0
        world.assert_untouched()
        assert "already seen 6" in capsys.readouterr().out

    def test_check_changes_nothing(self, world, capsys):
        assert world.run(check=True) == 0
        world.assert_untouched()
        assert list(world.state_dir.iterdir()) == []
        assert "0.8.1 would be installed now" in capsys.readouterr().out

    @pytest.mark.parametrize("code", [None, nu.SERVFAIL])
    def test_node_that_was_unhealthy_before(self, world, code):
        world.node.codes["0.8.0"] = {"udp": code, "tcp": 0}
        with pytest.raises(nu.UpdateError, match="not healthy now"):
            world.run()
        world.assert_untouched()
        assert world.state()["failed"] == []

    def test_full_disk(self, world, monkeypatch):
        monkeypatch.setattr(nu, "MIN_FREE_BYTES", 1 << 60)
        with pytest.raises(nu.UpdateError, match="MB free"):
            world.run()
        world.assert_untouched()


class TestGoingBack:
    @pytest.mark.parametrize(
        "fault, problem",
        [
            ("does not start", "did not answer within"),
            ("never answers", "did not answer within"),
            ("restarts", "the node restarted"),
            ("stops answering", "stopped answering"),
        ],
    )
    def test_keeps_the_database_as_it_is(self, world, fault, problem):
        world.node.faults["0.8.1"] = fault
        assert world.run() == 1
        assert world.node.running == "0.8.0"
        assert world.node.values() == ["from before"]
        assert world.node.calls.count("start") == 2
        assert problem in world.state()["last"]["result"]
        assert world.state()["failed"] == ["0.8.1"]
        assert not world.in_progress()

    def test_puts_the_database_back_when_it_has_to(self, world):
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        assert world.run() == 1
        assert world.node.running == "0.8.0"
        assert world.node.values() == ["from before"]
        assert world.node.calls.count("start") == 3

    def test_failed_version_is_not_tried_again_but_a_newer_one_is(self, world, capsys):
        world.node.faults["0.8.1"] = "does not start"
        world.run()
        world.node.calls.clear()
        assert world.run() == 0
        world.assert_untouched()
        assert "did not work on this node" in capsys.readouterr().out
        world.publish(serial=6, version="0.8.2")
        assert world.run() == 0
        assert world.node.running == "0.8.2"

    def test_now_tries_a_failed_version_again(self, world):
        world.node.faults["0.8.1"] = "does not start"
        world.run()
        world.node.faults.clear()
        assert world.run(now=True) == 0
        assert world.node.running == "0.8.1"

    def test_says_so_when_nothing_works_and_keeps_trying(self, world):
        real_stop = world.node.stop

        def stop():
            world.node.faults = {v: "does not start" for v in ("0.8.0", "0.8.1")}
            real_stop()

        world.node.stop = stop
        with pytest.raises(nu.NodeDown, match="needs a person"):
            world.run()
        assert world.in_progress()

        world.node.stop = real_stop
        world.node.faults = {"0.8.1": "does not start"}
        world.run()
        assert world.node.running == "0.8.0"
        assert world.node.values() == ["from before"]
        assert not world.in_progress()

    def test_leaves_a_node_alone_that_a_person_repaired(self, world):
        """Going back again would undo the repair and lose newer data."""
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        real_start = world.node.start

        def start():
            if world.node.target == "0.8.0":
                world.node.faults["0.8.0"] = "does not start"
            real_start()

        world.node.start = start
        with pytest.raises(nu.NodeDown):
            world.run()

        world.node.start = real_start
        world.node.faults.pop("0.8.0")
        real_start()
        conn = sqlite3.connect(world.node.data / "dmp.db")
        conn.execute("INSERT INTO records VALUES ('after the repair')")
        conn.commit()
        conn.close()
        world.node.calls.clear()
        assert world.run() == 0
        assert world.node.calls == []
        assert "after the repair" in world.node.values()
        assert world.state()["failed"] == ["0.8.1"]
        assert not world.in_progress()

    @pytest.mark.parametrize("lost", ["udp", "tcp"])
    @pytest.mark.parametrize("code", [None, nu.SERVFAIL, 5])
    def test_losing_one_transport_is_a_failure(self, world, lost, code):
        world.node.codes["0.8.1"] = {"udp": 0, "tcp": 0, lost: code}
        assert world.run() == 1
        assert world.node.running == "0.8.0"

    def test_what_never_worked_is_not_held_against_it(self, world):
        for version in ("0.8.0", "0.8.1"):
            world.node.codes[version] = {"udp": 5, "tcp": None}
        assert world.run() == 0
        assert world.node.running == "0.8.1"

    def test_better_answers_are_fine(self, world):
        world.node.codes["0.8.0"] = {"udp": 5, "tcp": 5}
        assert world.run() == 0
        assert world.node.running == "0.8.1"


class TestPowerCut:
    """Cut the power at every step. The next run ends with a working node."""

    @pytest.mark.parametrize(
        "fault, step",
        [(None, step) for step in range(1, 5)]
        + [(BREAKS_DATABASE, step) for step in range(1, 11)],
    )
    def test_next_run_repairs_it(self, world, fault, step):
        node = world.node
        if fault:
            node.faults["0.8.1"] = fault
        node.cut_after = step
        with pytest.raises(PowerCut):
            world.run()
        node.cut_after = None
        node.start()  # Booting starts whatever is switched on.
        world.run()
        assert node.running == ("0.8.0" if fault else "0.8.1")
        assert node.process() is not None
        assert node.values() == ["from before"]
        assert not world.in_progress()

    @pytest.mark.parametrize("step", [2, 3, 4])
    def test_updater_is_killed_but_the_machine_keeps_running(self, world, step):
        """Nothing starts the node again here, so the next run has to."""
        world.node.cut_after = step
        with pytest.raises(PowerCut):
            world.run()
        world.node.cut_after = None
        # There is nothing new any more, so this is only about the repair.
        world.publish(serial=6, version="0.8.0")
        world.run()
        assert world.node.running == "0.8.0"
        assert world.node.process() is not None

    def test_cut_while_the_database_is_put_back(self, world, monkeypatch):
        """An old version would happily start on a half restored database."""
        world.node.faults["0.8.1"] = BREAKS_DATABASE

        def restore_half(updater, folders):
            conn = sqlite3.connect(world.node.data / "dmp.db")
            conn.execute("PRAGMA user_version = 0")
            conn.commit()
            conn.close()
            raise PowerCut

        with monkeypatch.context() as patch:
            patch.setattr(nu.Updater, "restore_data", restore_half)
            with pytest.raises(PowerCut):
                world.run()
        world.node.start()
        assert world.node.values() == []
        world.run()
        assert world.node.running == "0.8.0"
        assert world.node.values() == ["from before"]

    def test_every_step_is_covered(self, world):
        """The test above has to grow when an update gets more steps."""
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        world.run()
        assert len(world.node.calls) == 10

    def test_gives_up_after_two(self, world):
        """A version that takes the whole machine down every time."""
        node = world.node
        for cuts_so_far in range(2):
            node.calls.clear()
            # From the second time on, the run first goes back: 3 more steps.
            node.cut_after = 4 + 3 * cuts_so_far
            with pytest.raises(PowerCut):
                world.run()
        node.cut_after = None
        assert world.run() == 0
        assert node.running == "0.8.0"
        assert world.state()["failed"] == ["0.8.1"]


class TestReleaseFile:
    @pytest.mark.parametrize(
        "field, value",
        [
            ("serial", 0),
            ("serial", True),
            ("serial", "5"),
            ("version", "0.8"),
            ("version", "../../etc"),
            ("min_version", None),
            ("issued", "yesterday"),
            ("wheel", {"url": "x"}),
            ("lock", {"url": "x", "sha256": "short"}),
            ("image", "example/dnsmesh-node:latest"),
            ("image", "--privileged example@sha256:" + "0" * 64),
        ],
    )
    def test_bad_field(self, world, field, value):
        world.publish(**{field: value})
        with pytest.raises(nu.UpdateError, match=f"bad {field}|cannot compare"):
            world.run()
        world.assert_untouched()


def test_dns_questions_against_a_real_server():
    server = DMPDnsServer(InMemoryDNSStore(), host="127.0.0.1", port=0)
    server.start()
    port = server.port
    try:
        assert nu.ask_udp("127.0.0.1", port, "example.com") in (0, 3, 5)
        assert nu.ask_tcp("127.0.0.1", port, "example.com") in (0, 3, 5)
    finally:
        server.stop()
    assert nu.ask_tcp("127.0.0.1", port, "example.com") is None


def test_changing_the_docker_image_keeps_the_rest_of_env(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# mine\nDMP_HTTP_TOKEN=secret\nDMP_IMAGE=old\nDMP_IMAGE_TAG=x")
    env.chmod(0o600)
    nu.Docker({"INSTALL_DIR": str(tmp_path)}).switch("new")
    assert env.read_text() == (
        "# mine\nDMP_HTTP_TOKEN=secret\nDMP_IMAGE_TAG=x\nDMP_IMAGE=new\n"
    )
    assert env.stat().st_mode & 0o777 == 0o600


def test_old_write_ahead_log_is_not_applied_to_a_restored_database(world):
    updater = nu.Updater(world.settings, world.trusted, world.state_dir)
    folders = [str(world.node.data)]
    updater.save_data(folders)
    (world.node.data / "dmp.db-wal").write_bytes(b"from the new version")
    (world.node.data / "operator.key").write_text("not a database")
    updater.restore_data(folders)
    names = {path.name for path in world.node.data.iterdir()}
    assert names == {"dmp.db", "operator.key"}
