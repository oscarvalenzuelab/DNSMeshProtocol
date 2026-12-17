"""Tests for deploy/auto-update/dnsmesh-node-update.

The node itself is faked here. tests/auto_update_e2e.py does real updates.
"""

import datetime
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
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
        self.calls = []
        self.removed = []
        self.tries = 0  # how often 0.8.1 was switched on
        self.accepted = []  # what clients were told is stored
        with self.connect() as conn:
            conn.execute("CREATE TABLE records (value)")
            conn.execute("INSERT INTO records VALUES ('from before')")
        conn.close()
        self.start()
        self.calls.clear()

    def connect(self):
        conn = sqlite3.connect(self.data / "dmp.db")
        conn.execute("PRAGMA synchronous = OFF")  # Faster, and only a test.
        return conn

    def _call(self, name):
        self.calls.append(name)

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
        self.tries += target == "0.8.1"
        self._call("switch")

    def start(self):
        self.starts += 1
        self.running = self.target
        self.born = self.clock.monotonic()
        conn = self.connect()
        if self.fault() == BREAKS_DATABASE:
            conn.execute("PRAGMA user_version = 2")
            conn.execute("DELETE FROM records")
            conn.commit()
        elif conn.execute("PRAGMA user_version").fetchone()[0] > 1:
            self.running = None  # Refuses a newer database.
        conn.close()
        self.write()
        self._call("start")

    def write(self):
        """A client stores something, when the node is there to take it."""
        if self.answers_http():
            value = f"{self.target} {len(self.accepted)}"
            with self.connect() as conn:
                conn.execute("INSERT INTO records VALUES (?)", (value,))
            conn.close()
            self.accepted.append(value)

    def lost(self):
        return {"from before", *self.accepted} - set(self.values())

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

    def remove(self, target):
        self.removed.append(target)

    def values(self):
        conn = self.connect()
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
        # Only slow here: nothing in these tests really loses power.
        monkeypatch.setattr(nu.os, "sync", lambda: None)
        monkeypatch.setattr(nu.os, "fsync", lambda fd: None)
        monkeypatch.setattr(nu, "http_ok", lambda *a: self.node.answers_http())
        monkeypatch.setattr(nu, "ask_udp", lambda *a: self.node.code("udp"))
        monkeypatch.setattr(nu, "ask_tcp", lambda *a: self.node.code("tcp"))
        self.publish()
        real_check = nu.check_signature
        seen = set()

        def check_once(*args):
            """The same files do not need a new process every time."""
            if args not in seen:
                real_check(*args)
                seen.add(args)

        monkeypatch.setattr(nu, "check_signature", check_once)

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

    def updater(self):
        updater = nu.Updater(self.settings, self.trusted, self.state_dir)
        updater.node = self.node
        return updater

    def run(self, now=False, retry=False):
        return self.updater().main(now, retry)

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
        assert world.node.lost() == set()
        assert world.node.calls == ["prepare", "stop", "switch", "start"]
        assert world.node.age() >= nu.WATCH_SECONDS
        assert world.node.removed == []
        assert world.state()["last"]["result"] == "updated from 0.8.0 to 0.8.1"
        assert not world.in_progress()

    def test_keeps_one_old_version_and_only_removes_its_own(self, world):
        for serial, version in ((5, "0.8.1"), (6, "0.8.2"), (7, "0.8.3")):
            world.publish(serial=serial, version=version)
            assert world.run() == 0
        # 0.8.0 was there before, so somebody else has to remove it.
        assert world.node.removed == ["0.8.1"]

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
        assert world.updater().check() == 0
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
        assert world.node.lost() == set()
        assert world.node.calls.count("start") == 2
        assert problem in world.state()["last"]["result"]
        assert world.state()["failed"] == ["0.8.1"]
        assert not world.in_progress()

    def test_puts_the_database_back_when_it_has_to(self, world):
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        assert world.run() == 1
        assert world.node.running == "0.8.0"
        assert world.node.lost() == set()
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

    def test_only_retry_tries_a_failed_version_again(self, world):
        """upgrade.sh uses --now, and some people run that from cron."""
        world.node.faults["0.8.1"] = "does not start"
        world.run()
        world.node.faults.clear()
        assert world.run(now=True) == 0
        assert world.node.running == "0.8.0"
        assert world.run(retry=True) == 0
        assert world.node.running == "0.8.1"

    def nothing_works(self, world):
        """End in NodeDown, because 0.8.0 does not start again either."""
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        real = world.node.switch

        def switch(target):
            world.node.faults["0.8.0"] = "does not start"
            real(target)

        world.node.switch = switch
        with pytest.raises(nu.NodeDown, match="needs a person"):
            world.run()
        world.node.switch = real
        assert world.in_progress()
        assert "needs a person" in world.state()["last"]["result"]

    def test_keeps_trying_to_start_a_node_that_is_down(self, world):
        self.nothing_works(world)
        with pytest.raises(nu.NodeDown):
            world.run()
        world.node.faults.pop("0.8.0")
        assert world.run() == 0
        assert world.node.running == "0.8.0"
        assert world.node.lost() == set()
        assert world.state()["failed"] == ["0.8.1"]
        assert not world.in_progress()

    @pytest.mark.parametrize("healthy", [True, False])
    def test_data_is_left_alone_after_a_person_was_asked(self, world, healthy):
        self.nothing_works(world)
        world.node.faults.pop("0.8.0")
        world.node.start()
        world.node.write()
        if not healthy:
            world.node.faults["0.8.0"] = "never answers"
            with pytest.raises(nu.NodeDown):
                world.run()
            world.node.faults.pop("0.8.0")
        world.run()
        assert world.node.running == "0.8.0"
        assert world.node.lost() == set()

    def test_failing_command_does_not_put_the_database_back(self, world):
        """It says nothing about the database, which has newer data in it."""
        world.node.faults["0.8.1"] = "stops answering"
        real = world.node.stop

        def stop():
            if world.node.target == "0.8.1":
                raise nu.UpdateError("systemctl: timed out")
            real()

        world.node.stop = stop
        with pytest.raises(nu.NodeDown):
            world.run()
        world.node.stop = real
        world.run()
        assert world.node.running == "0.8.0"
        assert world.node.lost() == set()

    def test_failing_start_command_does_not_put_the_database_back(self, world):
        world.node.faults["0.8.1"] = "stops answering"
        real = world.node.start

        def start():
            if world.node.target == "0.8.0":
                raise nu.UpdateError("docker: timed out")
            real()

        world.node.start = start
        with pytest.raises(nu.NodeDown, match="timed out"):
            world.run()
        world.node.start = real
        assert world.node.lost() == set()

        # A person repairs it, and later it has another problem. That must
        # not bring back databases from before the repair either.
        world.node.start()
        world.node.faults["0.8.0"] = "never answers"
        with pytest.raises(nu.NodeDown):
            world.run()
        assert world.node.lost() == set()

    def test_version_that_never_ran_has_not_failed(self, world, monkeypatch, capsys):
        with monkeypatch.context() as patch:
            patch.setattr(
                nu, "copy_file", lambda *a: (_ for _ in ()).throw(OSError(28))
            )
            for _ in range(2):
                assert world.run() == 1
                assert world.node.running == "0.8.0"
                assert world.node.lost() == set()
            assert world.state()["failed"] == []
            assert world.run() == 0
        assert "could not be installed 2 times" in capsys.readouterr().out

    def test_full_disk_while_the_database_is_put_back(self, world, monkeypatch):
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        real = nu.copy_file

        def copy(source, name, target, new_name):
            if new_name.endswith(".restore"):
                (world.node.data / new_name).write_bytes(b"half")
                raise OSError(28, "No space left on device")
            return real(source, name, target, new_name)

        monkeypatch.setattr(nu, "copy_file", copy)
        with pytest.raises(nu.NodeDown, match="No space left"):
            world.run()
        assert (world.state_dir / "backup/0/dmp.db").exists()
        assert not list(world.node.data.glob(".*.restore"))

    def test_one_lost_answer_before_does_not_turn_off_a_check(self, world, monkeypatch):
        real, lost = nu.ask_tcp, []

        def ask(*args):
            if not lost:
                return lost.append(1)
            return real(*args)

        monkeypatch.setattr(nu, "ask_tcp", ask)
        world.node.codes["0.8.1"] = {"udp": 0, "tcp": None}
        assert world.run() == 1
        assert world.node.running == "0.8.0"

    def test_node_that_stops_right_after_an_answer(self, world, monkeypatch):
        real_process, real_http, answered = world.node.process, nu.http_ok, []

        def http_ok(*args):
            result = real_http(*args)
            answered.append(world.node.target == "0.8.1")
            return result

        def process():
            return None if answered and answered.pop() else real_process()

        monkeypatch.setattr(nu, "http_ok", http_ok)
        world.node.process = process
        assert world.run() == 1
        assert world.state()["failed"] == ["0.8.1"]

    def test_one_slow_answer_is_not_a_failure(self, world, monkeypatch):
        slow = iter([False] * 2 + [True] * 1000)
        monkeypatch.setattr(
            nu,
            "http_ok",
            lambda *a: world.node.answers_http()
            and (world.node.target == "0.8.0" or world.node.age() < 30 or next(slow)),
        )
        assert world.run() == 0
        assert world.node.running == "0.8.1"

    @pytest.mark.parametrize("lost", ["udp", "tcp"])
    @pytest.mark.parametrize("code", [None, nu.SERVFAIL, 3, 5])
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


class CutAt:
    """Raise PowerCut at the n-th line the updater runs."""

    # These only look at the node, and run the same few lines very often.
    QUIET = {"watch", "probe", "good", "process", "log"}

    def __init__(self, line):
        self.left = line

    def __enter__(self):
        sys.settrace(self.call)
        return self

    def __exit__(self, *_):
        sys.settrace(None)

    def call(self, frame, event, arg):
        code = frame.f_code
        if code.co_filename == str(PROGRAM) and code.co_name not in self.QUIET:
            return self.line
        return None

    def line(self, frame, event, arg):
        if event == "line":
            self.left -= 1
            if self.left == 0:
                sys.settrace(None)
                raise PowerCut
        return self.line


class TestPowerCut:
    """Stop the updater at every line. Later runs always repair the node."""

    FAULTS = [None, "stops answering", BREAKS_DATABASE]

    @pytest.fixture
    def scene(self, tmp_path, keys, monkeypatch):
        """Makes a new world for every cut, signed only once."""
        first = World(tmp_path, keys, monkeypatch)
        counter = iter(range(10**6))

        def make(fault):
            shutil.rmtree(first.state_dir)
            first.state_dir.mkdir()
            root = tmp_path / f"node{next(counter)}"
            root.mkdir()
            first.node = FakeNode(root, first.clock)
            if fault:
                first.node.faults["0.8.1"] = fault
            return first

        return make

    def cut(self, world, line, reboot, action):
        """Returns whether the cut happened."""
        try:
            with CutAt(line):
                action()
        except PowerCut:
            if reboot:
                world.node.running = None
            return True
        except nu.NodeDown as exc:
            pytest.fail(f"line {line}: {exc}")
        return False

    def boot(self, world, line=0):
        """What systemd does. Returns whether it was cut off again."""
        if self.cut(world, line, True, world.updater().finish_restore):
            return True
        world.node.start()
        return False

    def settle(self, world, fault):
        for _ in range(4):
            world.node.write()
            world.run()
        node = world.node
        assert not world.in_progress()
        assert node.process() is not None
        assert node.lost() == set()
        assert node.tries <= 2
        if fault:
            assert node.running == "0.8.0"
            # After two cuts it gives up, also when it never saw the fault.
            state = world.state()
            assert state["failed"] or state["attempts"]["0.8.1"] == 2

    @pytest.mark.parametrize("reboot", [True, False])
    @pytest.mark.parametrize("fault", FAULTS)
    def test_one_cut(self, scene, fault, reboot):
        line = 0
        while True:
            line += 1
            world = scene(fault)
            if not self.cut(world, line, reboot, world.run):
                break
            if reboot:
                self.boot(world)
            self.settle(world, fault)
            if not fault:
                assert world.node.running == "0.8.1"
        assert line > 150, "this did not see the whole update"

    @pytest.mark.parametrize("fault", FAULTS)
    def test_two_cuts(self, scene, fault):
        """Too many pairs to try them all, so take some, always the same."""
        dice = random.Random(221)
        second_cuts = 0
        for _ in range(500):
            world = scene(fault)
            reboot = dice.random() < 0.7
            if self.cut(world, dice.randrange(1, 400), reboot, world.run) and reboot:
                while self.boot(world, dice.randrange(1, 400)):
                    second_cuts += 1
            world.node.write()
            reboot = dice.random() < 0.7
            if self.cut(world, dice.randrange(1, 250), reboot, world.run):
                second_cuts += 1
                if reboot:
                    self.boot(world)
            self.settle(world, fault)
        assert second_cuts > 200

    def test_cut_between_two_databases(self, world, monkeypatch):
        """Boot finishes the work, so the node never sees one old and one new."""
        (world.node.data / "tokens.db").write_bytes(
            (world.node.data / "dmp.db").read_bytes()
        )
        world.node.faults["0.8.1"] = BREAKS_DATABASE
        real = nu.os.replace
        done = []

        def replace(source, target, **kwargs):
            if str(source).endswith(".restore"):
                if done:
                    raise PowerCut
                done.append(target)
            real(source, target, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(nu.os, "replace", replace)
            with pytest.raises(PowerCut):
                world.run()
        assert done
        tokens = world.node.data / "tokens.db"
        tokens.write_bytes(b"half")
        world.updater().finish_restore()
        assert tokens.read_bytes() != b"half"
        world.node.start()
        assert world.node.running == "0.8.0"

    def test_cut_while_going_back_does_not_try_again(self, world):
        world.node.faults["0.8.1"] = "stops answering"
        real = world.node.switch

        def switch(target):
            real(target)
            if target == "0.8.0":
                raise PowerCut

        world.node.switch = switch
        with pytest.raises(PowerCut):
            world.run()
        world.node.switch = real
        world.node.start()
        world.run()
        assert world.state()["failed"] == ["0.8.1"]
        assert world.node.tries == 1

    def test_cut_after_success_is_still_a_success(self, world, monkeypatch):
        """A problem the node gets later is not the fault of the update."""

        def cut(*args):
            raise PowerCut

        with monkeypatch.context() as patch:
            patch.setattr(nu.Updater, "finish", cut)
            with pytest.raises(PowerCut):
                world.run()
        world.node.faults["0.8.1"] = "never answers"
        world.run()
        assert world.node.running == "0.8.1"
        assert "updated from 0.8.0 to 0.8.1" in world.state()["last"]["result"]

    def test_version_that_takes_the_machine_down_every_time(self, world):
        node = world.node
        real = world.clock.sleep

        def sleep(seconds):
            real(seconds)
            if node.running == "0.8.1" and node.age() > 60:
                raise PowerCut

        world.clock.sleep = sleep
        for _ in range(2):
            with pytest.raises(PowerCut):
                world.run()
            node.start()
        world.run()
        assert node.running == "0.8.0"
        assert node.lost() == set()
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
            ("image", "--help@sha256:" + "0" * 64),
            ("lock", {"url": "file:///etc/passwd", "sha256": "0" * 64}),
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


class TestDatabases:
    def saved(self, world):
        updater = world.updater()
        folders = [str(world.node.data)]
        return updater, {"folders": folders, "saved": updater.save_data(folders)}

    def test_newer_write_ahead_log_is_not_applied(self, world):
        data = world.node.data
        updater, journal = self.saved(world)
        conn = sqlite3.connect(data / "dmp.db", isolation_level=None)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("INSERT INTO records VALUES ('newer')")
        assert (data / "dmp.db-wal").stat().st_size > 0
        (data / "operator.key").write_text("not a database")
        updater.restore_data(journal)
        assert {path.name for path in data.iterdir()} == {"dmp.db", "operator.key"}
        assert "newer" not in world.node.values()
        conn.close()

    def test_finds_databases_by_what_is_in_them(self, world):
        data = world.node.data
        (data / "dmp.db").rename(data / "records")
        (data / "notes.db").write_text("not a database")
        assert [name for _, name, _ in self.saved(world)[1]["saved"]] == ["records"]

    def test_links_made_by_the_node_are_not_followed(self, world, tmp_path):
        data, victim = world.node.data, tmp_path / "victim"
        updater, journal = self.saved(world)
        victim.write_text("belongs to root")
        for name in ("dmp.db", ".dmp.db.restore"):
            (data / name).unlink(missing_ok=True)
            (data / name).symlink_to(victim)
        updater.restore_data(journal)
        assert victim.read_text() == "belongs to root"
        assert not (data / "dmp.db").is_symlink()
        assert world.node.lost() == set()

        moved = data.rename(tmp_path / "elsewhere")
        data.symlink_to(moved)
        with pytest.raises(OSError):
            updater.restore_data(journal)
        with pytest.raises(OSError):
            updater.save_data(journal["folders"])

    def test_link_that_appears_at_the_last_moment(self, world, tmp_path):
        """After the list of databases was made, but before the copy."""
        (tmp_path / "secret").write_text("belongs to root")
        (world.node.data / "late.db").symlink_to(tmp_path / "secret")
        folder = nu.open_dir(world.node.data)
        with pytest.raises(OSError):
            nu.copy_file(folder, "late.db", folder, "copy.db")
        os.close(folder)

    def test_second_folder_that_cannot_be_put_back(self, world, tmp_path, monkeypatch):
        """Then the first one stays as it is too, because they belong together."""
        second = tmp_path / "second"
        second.mkdir()
        for folder in (world.node.data, second):
            (folder / "more.db").write_bytes((world.node.data / "dmp.db").read_bytes())
        updater = world.updater()
        folders = [str(world.node.data), str(second)]
        journal = {"folders": folders, "saved": updater.save_data(folders)}
        world.node.write()
        real = nu.copy_file
        left = [3]

        def copy(*args):
            left[0] -= 1
            if left[0] == 0:
                raise OSError(28, "No space left on device")
            return real(*args)

        monkeypatch.setattr(nu, "copy_file", copy)
        with pytest.raises(OSError):
            updater.restore_data(journal)
        assert world.node.lost() == set()
        assert not list(tmp_path.rglob("*.restore"))

    def test_folder_that_somebody_else_could_swap(self, tmp_path):
        assert nu.only_root_can_move([Path("/var/lib")])
        with pytest.raises(nu.UpdateError, match="must belong to root"):
            nu.only_root_can_move([tmp_path / "data"])

    def test_incomplete_copy_changes_nothing(self, world):
        updater, journal = self.saved(world)
        with open(updater.backup / "0/dmp.db", "ab") as copy:
            copy.truncate(100)
        with pytest.raises(nu.UpdateError, match="not complete"):
            updater.restore_data(journal)
        assert world.node.lost() == set()
