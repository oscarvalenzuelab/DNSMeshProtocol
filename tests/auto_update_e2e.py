#!/usr/bin/env python3
"""Update a real node, natively or in Docker, through good and bad releases.

Needs root and a machine that can be thrown away, because it installs a node
under /opt/dnsmesh. CI runs it. It is not collected by pytest.

    sudo python3 tests/auto_update_e2e.py native
    sudo python3 tests/auto_update_e2e.py docker
"""

import datetime
import functools
import hashlib
import http.server
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import venv
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORK = Path("/tmp/dnsmesh-e2e")
WEB = WORK / "web"
OPT = Path("/opt/dnsmesh")
PROGRAM = Path("/usr/local/sbin/dnsmesh-node-update")
STATE = Path("/var/lib/dnsmesh-update")
PORT = 8999
DNS_PORT = 5300
REGISTRY = "localhost:5000/dnsmesh-node"

UPGRADES_DATABASE = (
    "import os, sqlite3\n"
    "c = sqlite3.connect(os.environ['DMP_DB_PATH'])\n"
    "c.execute('DROP TABLE IF EXISTS marker')\n"
    "c.execute('PRAGMA user_version = 99')\n"
    "c.commit()\n"
    "raise SystemExit('upgraded the database and died')\n"
)

# What is put at the top of dmp/server/__main__.py to spoil a release.
FAULTS = {
    "0.9.0": "",
    "0.9.1": "",
    "0.9.2": "raise SystemExit('broken on purpose')\n",
    "0.9.3": (
        # Hangs every thread: this match never ends and never lets go of the
        # interpreter. Process 1 in a container ignores a SIGSTOP to itself.
        "import re, threading\n"
        "threading.Timer(15, re.match, ('(a+)+$', 'a' * 99 + 'b')).start()\n"
    ),
    "0.9.4": UPGRADES_DATABASE,
    "0.9.5": "",
    "0.9.6": UPGRADES_DATABASE,
}


def sh(*args, ok=(0,), **kwargs):
    print("+", *args, flush=True)
    done = subprocess.run(
        [str(a) for a in args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        **kwargs,
    )
    print(done.stdout, flush=True)
    if done.returncode not in ok:
        raise SystemExit(f"{args[0]} returned {done.returncode}")
    return done.stdout


def build_wheels():
    tools = WORK / "tools"
    venv.create(tools, with_pip=True)
    sh(tools / "bin/pip", "install", "-q", "setuptools", "wheel")
    for version, fault in FAULTS.items():
        tree = WORK / "src" / version
        tree.mkdir(parents=True)
        shutil.copytree(REPO / "dmp", tree / "dmp")
        for name in ("setup.py", "README.md", "requirements.txt"):
            shutil.copy(REPO / name, tree / name)
        for path, pattern in (
            (tree / "setup.py", r'(?m)^( *version=")[^"]+'),
            (tree / "dmp/__init__.py", r'(?m)^(__version__ = ")[^"]+'),
        ):
            text, count = re.subn(pattern, rf"\g<1>{version}", path.read_text())
            assert count == 1, path
            path.write_text(text)
        entry = tree / "dmp/server/__main__.py"
        entry.write_text(fault + entry.read_text())
        sh(tools / "bin/pip", "wheel", "-q", "--no-deps", "-w", WEB, tree)
    shutil.copy(REPO / "requirements-node.lock", WEB)


def build_images():
    sh("docker", "run", "-d", "--name", "e2e-registry", "-p", "5000:5000", "registry:2")
    sh("docker", "build", "-q", "-t", "e2e-base", REPO)
    digests = {}
    for version in FAULTS:
        wheel = wheel_name(version)
        (WEB / "Dockerfile").write_text(
            "FROM e2e-base\nUSER root\n"
            f"COPY {wheel} /tmp/\n"
            f"RUN pip install -q --no-deps --force-reinstall /tmp/{wheel}\n"
            "USER dmp\n"
        )
        sh("docker", "build", "-q", "-t", f"{REGISTRY}:{version}", WEB)
        sh("docker", "push", "-q", f"{REGISTRY}:{version}")
        found = sh(
            *("docker", "image", "inspect", f"{REGISTRY}:{version}"),
            *("-f", "{{index .RepoDigests 0}}"),
        )
        digests[version] = found.strip()
        sh("docker", "image", "rm", f"{REGISTRY}:{version}")
    return digests


def wheel_name(version):
    return f"dnsmesh-{version}-py3-none-any.whl"


class Releases:
    def __init__(self, digests):
        self.digests = digests
        self.serial = 0
        sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", WORK / "key")

    def item(self, name):
        return {
            "url": f"http://127.0.0.1:{PORT}/{name}",
            "sha256": hashlib.sha256((WEB / name).read_bytes()).hexdigest(),
        }

    def publish(self, version):
        self.serial += 1
        now = datetime.datetime.now(datetime.timezone.utc)
        path = WEB / "node.json"
        path.write_text(
            json.dumps(
                {
                    "serial": self.serial,
                    "version": version,
                    "min_version": "0.9.0",
                    "issued": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "wheel": self.item(wheel_name(version)),
                    "lock": self.item("requirements-node.lock"),
                    "image": self.digests.get(version, "x@sha256:" + "0" * 64),
                }
            )
        )
        (WEB / "node.json.sig").unlink(missing_ok=True)
        sh(
            *("ssh-keygen", "-q", "-Y", "sign", "-n", "dnsmesh-node-release"),
            *("-f", WORK / "key", path),
        )


class NativeNode:
    conf = Path("/etc/dnsmesh/update.conf")

    def install(self, releases):
        """The same files that deploy/native-ubuntu/install.sh leaves."""
        sh("useradd", "--system", "--no-create-home", "dnsmesh")
        self.data = Path("/var/lib/dmp")
        for path in (OPT, self.conf.parent, self.data):
            path.mkdir(parents=True)
        shutil.chown(self.data, "dnsmesh", "dnsmesh")
        venv.create(OPT / "venv", with_pip=True)
        pip = OPT / "venv/bin/pip"
        lock = WEB / "requirements-node.lock"
        sh(pip, "install", "-q", "--require-hashes", "-r", lock)
        sh(pip, "install", "-q", "--no-deps", WEB / wheel_name("0.9.0"))
        (self.conf.parent / "node.env").write_text(
            "DMP_DOMAIN=e2e.example.com\n"
            f"DMP_DNS_HOST=127.0.0.1\nDMP_DNS_PORT={DNS_PORT}\n"
            "DMP_HTTP_HOST=127.0.0.1\nDMP_HTTP_PORT=8053\n"
            "DMP_DB_PATH=/var/lib/dmp/dmp.db\n"
            "DMP_OPERATOR_TOKEN=e2e-only\nDMP_HTTP_TOKEN=e2e-only\n"
        )
        shutil.copy(
            REPO / "deploy/native-ubuntu/dnsmesh-node.service", "/etc/systemd/system"
        )
        sh("systemctl", "daemon-reload")
        sh("systemctl", "enable", "--now", "dnsmesh-node")

    def stop(self):
        sh("systemctl", "stop", "dnsmesh-node")

    def start(self):
        sh("systemctl", "start", "dnsmesh-node")

    def version(self):
        """What the running process has loaded, not what is on disk."""
        pid = sh("systemctl", "show", "-p", "MainPID", "--value", "dnsmesh-node")
        home = re.search(
            rf"{OPT}/releases/([0-9.]+)/", Path(f"/proc/{pid.strip()}/maps").read_text()
        )
        return home.group(1) if home else None

    def logs(self):
        sh("journalctl", "-u", "dnsmesh-node", "-n", "80", "--no-pager")


class DockerNode:
    conf = OPT / "update.conf"

    def compose(self, *args):
        env, recipe = OPT / ".env", OPT / "compose.yml"
        return sh("docker", "compose", "--env-file", env, "-f", recipe, *args)

    def install(self, releases):
        """The same files that deploy/digitalocean/quickstart.sh leaves."""
        OPT.mkdir(parents=True)
        recipe = (REPO / "deploy/docker/compose.yml").read_text()
        # How it looked before this feature, and not on a port that is taken.
        recipe, count = re.subn(
            r"\$\{DMP_IMAGE:-.*\}\}", f"{REGISTRY}:${{DMP_IMAGE_TAG:-latest}}", recipe
        )
        assert count == 1
        recipe = recipe.replace('"53:5353/', f'"127.0.0.1:{DNS_PORT}:5353/')
        (OPT / "compose.yml").write_text(recipe)
        (OPT / "Caddyfile").write_text("")
        (OPT / ".env").write_text(
            "DMP_NODE_HOSTNAME=e2e.example.com\n"
            "DMP_HTTP_TOKEN=e2e-only\nDMP_IMAGE_TAG=0.9.0\n"
        )
        (OPT / ".env").chmod(0o600)
        self.compose("up", "-d", "dnsmesh-node")
        volume = sh(
            *("docker", "inspect", "dnsmesh-node", "-f"),
            "{{range .Mounts}}{{.Source}}{{end}}",
        )
        self.data = Path(volume.strip())

    def stop(self):
        self.compose("stop", "dnsmesh-node")

    def start(self):
        self.compose("start", "dnsmesh-node")

    def version(self):
        return sh(
            *("docker", "exec", "dnsmesh-node", "python", "-c"),
            "import dmp; print(dmp.__version__)",
        ).strip()

    def logs(self):
        sh("docker", "logs", "--tail", "80", "dnsmesh-node")


def update(node, *flags, ok=(0,)):
    return sh(PROGRAM, "--config", node.conf, *flags, ok=ok)


def kill_in_phase(node, phase, seconds):
    """Kill the updater when it has been in a phase for some seconds."""
    updater = subprocess.Popen([PROGRAM, "--config", node.conf])
    journal = STATE / "in-progress.json"
    for _ in range(1200):
        if journal.exists() and json.loads(journal.read_text())["phase"] == phase:
            break
        time.sleep(0.1)
    else:
        raise SystemExit(f"the update never got to {phase!r}")
    time.sleep(seconds)
    updater.kill()
    updater.wait()


def marker(node):
    conn = sqlite3.connect(f"file:{node.data}/dmp.db?mode=ro", uri=True)
    try:
        return conn.execute("SELECT value FROM marker").fetchone()[0]
    finally:
        conn.close()


def expect(what, found, wanted):
    if found != wanted:
        raise SystemExit(f"FAILED {what}: found {found!r}, wanted {wanted!r}")
    print(f"OK {what}: {found!r}", flush=True)


def wait_healthy():
    for _ in range(60):
        check = "import runpy,sys; m=runpy.run_path(sys.argv[1]); "
        check += (
            f"sys.exit(m['ask_tcp']('127.0.0.1', {DNS_PORT}, 'example.com') is None)"
        )
        if subprocess.run(
            [sys.executable, "-c", check, str(PROGRAM_SOURCE)]
        ).returncode:
            time.sleep(1)
            continue
        return
    raise SystemExit("the node did not start")


PROGRAM_SOURCE = REPO / "deploy/auto-update/dnsmesh-node-update"


def scenarios(node, releases):
    releases.publish("0.9.0")
    node.install(releases)
    wait_healthy()
    node.stop()
    conn = sqlite3.connect(node.data / "dmp.db")
    conn.execute("CREATE TABLE marker (value)")
    conn.execute("INSERT INTO marker VALUES ('precious')")
    conn.commit()
    conn.close()
    node.start()
    wait_healthy()

    setup = WORK / "auto-update"
    shutil.copytree(REPO / "deploy/auto-update", setup)
    with open(setup / "release-keys", "a") as keys:
        keys.write(
            'dnsmesh-release namespaces="dnsmesh-node-release" '
            + (WORK / "key.pub").read_text()
        )
    env = {**os.environ, "DNSMESH_MANIFEST_URL": f"http://127.0.0.1:{PORT}/node.json"}
    sh("bash", setup / "setup.sh", "--delay-hours", "0", env=env)
    sh("bash", setup / "setup.sh", env=env)  # Safe to run again.
    expect("settings", "DELAY_HOURS=0" in node.conf.read_text(), True)
    sh("systemctl", "is-active", "dnsmesh-node-update.timer")
    expect("turned on", "ENABLED=1" in node.conf.read_text(), True)
    for name in ("restore", "recover"):
        unit = f"dnsmesh-node-update-{name}.service"
        sh("systemctl", "is-enabled", unit)
        sh("systemctl", "start", unit)  # Nothing to do, so it must not fail.
    sh(
        "systemd-analyze",
        "verify",
        "dnsmesh-node-update.timer",
        "dnsmesh-node-update-restore.service",
    )

    # The first update takes its real time. The others use a shorter watch.
    releases.publish("0.9.1")
    sh("systemctl", "start", "dnsmesh-node-update.service")
    expect("good release", node.version(), "0.9.1")
    expect("good release keeps the data", marker(node), "precious")
    update(node, "--status")

    text = PROGRAM.read_text()
    for name, seconds in (("START", 30), ("WATCH", 40), ("WATCH_OLD", 10)):
        text, count = re.subn(
            rf"(?m)^{name}_SECONDS = \d+", f"{name}_SECONDS = {seconds}", text
        )
        assert count == 1
    PROGRAM.write_text(text)

    for version, what in (
        ("0.9.2", "release that does not start"),
        ("0.9.3", "release that stops answering"),
        ("0.9.4", "release that upgrades the database and dies"),
    ):
        releases.publish(version)
        out = update(node, ok=(1,))
        expect(what, node.version(), "0.9.1")
        expect(f"{what}: data", marker(node), "precious")
        expect(f"{what}: noted", f"{version} is not installed" in out, True)
        restored = "putting back the databases" in out
        expect(f"{what}: database put back", restored, version == "0.9.4")
        expect(f"{what}: not tried again", "Waiting" in update(node), True)

    # Kill the updater while the new version is being watched. The node is
    # fine, so the next run has to notice that and leave it running.
    releases.publish("0.9.5")
    kill_in_phase(node, "trying", 10)
    expect("killed updater leaves the new one running", node.version(), "0.9.5")
    out = update(node)
    expect("killed updater: next run", "updated from 0.9.1 to 0.9.5" in out, True)
    expect("killed updater: data", marker(node), "precious")

    # Kill it while it goes back. The service that runs at boot repairs it.
    releases.publish("0.9.6")
    kill_in_phase(node, "back", 0)
    sh("systemctl", "start", "dnsmesh-node-update-recover.service")
    expect("boot service is done", (STATE / "in-progress.json").exists(), False)
    out = update(node)
    expect("killed while going back", node.version(), "0.9.5")
    expect("killed while going back: data", marker(node), "precious")
    expect("killed while going back: noted", "0.9.6 did not work" in out, True)

    sh("bash", setup / "setup.sh", "--remove")
    expect("removed", PROGRAM.exists() or node.conf.exists(), False)
    expect("still runs after removal", node.version(), "0.9.5")
    if isinstance(node, DockerNode):
        node.compose("up", "-d", "--pull", "never", "dnsmesh-node")
        expect("and after the next start", node.version(), "0.9.5")


def main():
    kind = sys.argv[1]
    assert os.geteuid() == 0, "needs root"
    assert not OPT.exists(), f"{OPT} exists. Only run this on a machine to throw away"
    WEB.mkdir(parents=True)
    build_wheels()
    digests = build_images() if kind == "docker" else {}
    handler = functools.partial(
        http.server.SimpleHTTPRequestHandler, directory=str(WEB)
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    node = {"native": NativeNode, "docker": DockerNode}[kind]()
    try:
        scenarios(node, Releases(digests))
    except BaseException:
        node.logs()
        raise
    print("ALL OK")


if __name__ == "__main__":
    main()
