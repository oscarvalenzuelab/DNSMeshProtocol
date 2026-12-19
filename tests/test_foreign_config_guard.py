"""The CLI must refuse a config belonging to the Rust CLI / desktop app.

Both implementations write ``~/.dmp/config.yaml``. Measured 2026-12-18, the
two key sets do not overlap at all: this CLI writes 34 top-level keys led by
``username``; the Rust CLI and the Tauri desktop app write four — ``publish``,
``kdf_salt_base64``, ``verifier_spk_hex`` and ``claim_via`` — and keep the
identity itself in a SQLCipher-encrypted ``dmp-rs.sqlite`` beside it.

Two failures followed, both silent:

* ``init --force`` overwrote the other implementation's config and orphaned its
  database. Those keys are the only thing pointing at it, and the identity keys
  exist nowhere else, so that is unrecoverable.
* ``identity show`` did not error. It derived keys from the given passphrase
  against an absent ``kdf_salt`` and printed a confident identity belonging to
  nobody.

The fixtures below are the real on-disk shapes, with key material replaced by
obvious placeholders; the structure is copied verbatim rather than imagined,
because a fixture built from the guard's own idea of the format cannot test
whether the guard recognises the real thing.
"""

from __future__ import annotations

import sqlite3

import pytest
import yaml

from dmp import cli

# Verbatim structure of ~/.dmp/identities/<user>/config.yaml as written by the
# desktop app (dnsmesh-app 0.1.0-alpha.14). Values are placeholders.
APP_CONFIG = """\
publish:
  zone: dmp.example.test
  server: example.test:53
  tsig_key_name: someone-0000-0000.dmp.example.test.
  tsig_algorithm: hmac-sha256
  tsig_secret_path: /home/someone/.dmp/identities/someone/tsig.key
kdf_salt_base64: AAAAAAAAAAAAAAAAAAAAAA==
verifier_spk_hex: 00000000000000000000000000000000000000000000000000000000000000ff
claim_via:
- dmp.other.test
"""


def _write(home, name, text):
    home.mkdir(parents=True, exist_ok=True)
    path = home / name
    path.write_text(text)
    return path


class TestAForeignConfigIsRefused:
    def test_the_app_config_is_refused_rather_than_misread_as_an_identity(
        self, config_home, monkeypatch, capsys
    ):
        """`identity show` must refuse, not print somebody else's identity.

        The bug was not a crash. It printed a well-formed public_key,
        signing_public_key and user_id derived from the supplied passphrase
        against an absent salt. So asserting "it failed" is not enough: the
        test also pins that no identity field reached stdout, which is the
        thing a user would have believed.
        """
        _write(config_home, "config.yaml", APP_CONFIG)
        monkeypatch.setenv("DMP_PASSPHRASE", "whatever-the-user-types")

        rc = cli.main(["identity", "show"])
        out = capsys.readouterr()

        assert rc != 0
        # Names what it found and where, so the user can act on it.
        assert "config.yaml" in out.err
        assert "dnsmesh-app" in out.err or "Rust" in out.err or "desktop" in out.err
        # The failure this guard exists to stop: a confident wrong identity.
        for leaked in ("public_key", "signing_public_key", "user_id"):
            assert leaked not in out.out

    def test_a_sibling_rust_database_alone_is_enough_to_refuse(
        self, config_home, monkeypatch, capsys
    ):
        """An encrypted database beside a config with no username is the signal.

        The Rust CLI's flat layout is config.yaml + dmp-rs.sqlite. Even if the
        config were empty or hand-edited, destroying it strands the database,
        so the database's presence refuses on its own.
        """
        _write(config_home, "config.yaml", "{}\n")
        (config_home / "dmp-rs.sqlite").write_bytes(b"\x33\x71\x66\xf5not-a-plain-db")
        monkeypatch.setenv("DMP_PASSPHRASE", "x")

        rc = cli.main(["identity", "show"])
        out = capsys.readouterr()

        assert rc != 0
        assert "dmp-rs.sqlite" in out.err


class TestInitForceCannotDestroyIt:
    def test_force_overwrites_our_own_config(self, config_home, capsys):
        """Control: --force must still do its job on a config of ours.

        Without this, the refusal test below would pass for a build where
        --force never overwrites anything, which is the opposite defect.
        """
        cli.main(["init", "--no-default-resolvers", "alice", "--domain", "a.test"])
        first = (config_home / "config.yaml").read_bytes()

        cli.main(
            ["init", "--no-default-resolvers", "bob", "--domain", "b.test", "--force"]
        )
        second = (config_home / "config.yaml").read_bytes()

        assert first != second
        assert yaml.safe_load(second)["username"] == "bob"

    def test_force_refuses_a_foreign_config_and_changes_nothing_on_disk(
        self, config_home, capsys
    ):
        """--force means "replace my config", never "replace a different program's"."""
        path = _write(config_home, "config.yaml", APP_CONFIG)
        before = path.read_bytes()

        with pytest.raises(SystemExit) as exc:
            cli.main(
                [
                    "init",
                    "--no-default-resolvers",
                    "someone",
                    "--domain",
                    "x.test",
                    "--force",
                ]
            )

        assert exc.value.code != 0
        # Byte-identical, not merely "still a file" or "still parses".
        assert path.read_bytes() == before
        assert "config.yaml" in capsys.readouterr().err


class TestOurOwnConfigsStillLoad:
    def test_a_legacy_config_without_kdf_salt_still_loads(self, config_home):
        """A config predating the kdf_salt field must keep working.

        dmp/cli.py falls back to the library default salt when kdf_salt is
        absent, explicitly for configs written before the field existed.
        Refusing those would break more installs than the bug being fixed, so
        this pins the back-compat rather than assuming the guard preserved it.

        Asserts the values that came back, not merely that nothing raised: a
        load that failed for an unrelated reason would satisfy "no exception".
        """
        _write(
            config_home,
            "config.yaml",
            yaml.safe_dump({"username": "oldtimer", "domain": "legacy.test"}),
        )

        cfg = cli.CLIConfig.load(config_home / "config.yaml")

        assert cfg.username == "oldtimer"
        assert cfg.domain == "legacy.test"
        assert cfg.kdf_salt == ""

    def test_a_current_config_loads(self, config_home):
        cli.main(["init", "--no-default-resolvers", "carol", "--domain", "c.test"])

        cfg = cli.CLIConfig.load(config_home / "config.yaml")

        assert cfg.username == "carol"
        assert cfg.domain == "c.test"
        assert cfg.kdf_salt != ""


@pytest.fixture
def config_home(tmp_path, monkeypatch):
    home = tmp_path / "dmp-home"
    monkeypatch.setenv("DMP_CONFIG_HOME", str(home))
    monkeypatch.setenv("DMP_TOKENS_HOME", str(tmp_path / "tokens"))
    return home


class TestTheMultiIdentityLayout:
    """The shape every desktop-app user actually has.

    ~/.dmp/identities/index.yaml with one directory per identity, and no
    config.yaml at the top level at all. Found by pointing the guard at a real
    installation rather than at a fixture: the fixtures above all have a
    config.yaml, so none of them could reach this case.
    """

    def test_the_app_identities_dir_is_refused_before_the_run_init_advice(
        self, config_home, monkeypatch, capsys
    ):
        """ "run `dnsmesh init`" is the wrong advice in someone else's directory.

        Before this, the absent-config check won the race and told the user to
        init here, which is how a split-brain ~/.dmp gets made.
        """
        (config_home / "identities" / "someone").mkdir(parents=True)
        (config_home / "identities" / "index.yaml").write_text(
            "active: someone\nidentities:\n- username: someone\n  domain: a.test\n"
        )
        monkeypatch.setenv("DMP_PASSPHRASE", "x")

        rc = cli.main(["identity", "show"])
        out = capsys.readouterr()

        assert rc != 0
        assert "index.yaml" in out.err
        # The specific regression: it must not send the user to init here.
        assert "dnsmesh init" not in out.err

    def test_init_refuses_rather_than_adding_a_config_beside_their_identities(
        self, config_home, capsys
    ):
        (config_home / "identities").mkdir(parents=True)
        (config_home / "identities" / "index.yaml").write_text("active: someone\n")

        with pytest.raises(SystemExit) as exc:
            cli.main(["init", "--no-default-resolvers", "someone"])

        assert exc.value.code != 0
        assert not (config_home / "config.yaml").exists()


class TestASaveDoesNotStripWhatWeDoNotModel:
    """The Rust CLI defaults to this same ~/.dmp/config.yaml, by design.

    `crates/dnsmesh-cli/src/config.rs` honours $DMP_CONFIG_HOME then ~/.dmp and
    reads `username`, `domain` and `kdf_salt` in the same spellings and the same
    hex as this CLI, explicitly so one passphrase derives one identity in both.

    So a shared config is the supported arrangement, not a mistake, and this
    CLI must not quietly delete the half it does not model. Re-emitting
    `asdict(self)` alone did exactly that, through any of 15 config-writing
    commands rather than only `init --force`.
    """

    FOREIGN_KEYS = {
        "db_path": "/custom/dmp-rs.sqlite",
        "resolvers": ["9.9.9.9"],
        "publish": {"zone": "a.test", "server": "ns.a.test:53"},
        "cloudflare": {"zone_id": "deadbeef"},
    }
    # Written by the desktop app's per-identity config, never by this CLI.
    APP_KEYS = {
        "kdf_salt_base64": "AAAAAAAAAAAAAAAAAAAAAA==",
        "verifier_spk_hex": "00" * 32,
        "claim_via": ["dmp.other.test"],
    }

    def _shared_config(self, config_home):
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {"username": "someone", "domain": "a.test", "kdf_salt": "ab" * 32}
                | self.FOREIGN_KEYS
            )
        )
        return path

    def test_a_save_keeps_every_key_we_do_not_model(self, config_home):
        path = self._shared_config(config_home)

        cfg = cli.CLIConfig.load(path)
        cfg.save(path)

        after = yaml.safe_load(path.read_text())
        # Equality, not "contains": a subset check passes for a save that kept
        # one key and dropped three, which is the regression itself.
        assert {k: after.get(k) for k in self.FOREIGN_KEYS} == self.FOREIGN_KEYS

    def test_our_own_fields_still_win_over_what_was_there(self, config_home):
        """Control: preserving must not become "never update anything".

        Without this, the test above would pass for a save() that wrote
        nothing at all.
        """
        path = self._shared_config(config_home)

        cfg = cli.CLIConfig.load(path)
        cfg.username = "renamed"
        cfg.save(path)

        after = yaml.safe_load(path.read_text())
        assert after["username"] == "renamed"
        assert after["db_path"] == self.FOREIGN_KEYS["db_path"]

    @pytest.mark.parametrize("key", sorted(FOREIGN_KEYS | APP_KEYS))
    def test_init_force_refuses_a_config_carrying_a_rust_only_key(
        self, config_home, key, capsys
    ):
        """`init --force` must not mint over a config the Rust CLI wrote.

        A save keeps these keys, but `init` replaces `kdf_salt` and `domain`,
        and the Rust CLI's identity lives wherever `db_path` points rather than
        beside this file. So any one key only the Rust client writes makes the
        directory the other client's, and --force does not override that. Each
        key alone, so a guard that knew only some of them fails here.
        """
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {
                    "username": "someone",
                    "domain": "a.test",
                    "kdf_salt": "ab" * 32,
                    key: (self.FOREIGN_KEYS | self.APP_KEYS)[key],
                }
            )
        )
        before = path.read_bytes()

        with pytest.raises(SystemExit) as exc:
            cli.main(
                [
                    "init",
                    "--no-default-resolvers",
                    "someone",
                    "--domain",
                    "b.test",
                    "--force",
                ]
            )

        assert exc.value.code != 0
        # Byte-identical: a new kdf_salt is invisible in a "still parses" check.
        assert path.read_bytes() == before
        assert key in capsys.readouterr().err


class TestInitWillNotMintOverAnExistingIdentity:
    """`init` is not a read, and `username` does not make a directory ours.

    A Rust-CLI home carries a username we are happy to read, so the
    cannot-read-this check passes it. But `init` mints a *new* identity:
    measured 2026-12-18 it replaced `kdf_salt` with fresh random bytes and reset
    `domain` to mesh.local, while every unmodelled key survived. The file looked
    untouched and the passphrase derived a different identity -- worse than the
    original bug, because preserving the other keys hid the damage.

    The earlier strip test passes over exactly this state, which is why it
    needed a test of its own rather than a stronger assertion.
    """

    def _rust_cli_home(self, config_home, with_store=True):
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {
                    "username": "someone",
                    "domain": "dmp.example.test",
                    "kdf_salt": "ab" * 32,
                    "db_path": "/custom/dmp-rs.sqlite",
                }
            )
        )
        if with_store:
            (config_home / "dmp-rs.sqlite").write_bytes(b"\x33\x71encrypted")
        return path

    def test_force_refuses_where_an_encrypted_store_already_exists(self, config_home):
        path = self._rust_cli_home(config_home)
        before = path.read_bytes()

        with pytest.raises(SystemExit) as exc:
            cli.main(["init", "--no-default-resolvers", "someone", "--force"])

        assert exc.value.code != 0
        assert path.read_bytes() == before

    def test_the_identity_bearing_keys_are_what_must_not_move(self, config_home):
        """Names the two fields whose change is invisible and identity-fatal."""
        path = self._rust_cli_home(config_home)

        with pytest.raises(SystemExit):
            cli.main(["init", "--no-default-resolvers", "someone", "--force"])

        after = yaml.safe_load(path.read_text())
        assert after["kdf_salt"] == "ab" * 32
        assert after["domain"] == "dmp.example.test"

    def test_a_db_path_pointing_at_an_existing_store_is_named(
        self, config_home, tmp_path, capsys
    ):
        """The Rust CLI keeps its store wherever `db_path` says, not beside us.

        So the sibling check alone passes this home, and `init --force` used to
        replace `kdf_salt` while the encrypted store sat in another directory.
        """
        store = tmp_path / "elsewhere" / "dmp-rs.sqlite"
        store.parent.mkdir()
        store.write_bytes(b"\x33\x71encrypted")
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {
                    "username": "someone",
                    "domain": "a.test",
                    "kdf_salt": "ab" * 32,
                    "db_path": str(store),
                }
            )
        )
        before = path.read_bytes()

        with pytest.raises(SystemExit) as exc:
            cli.main(["init", "--no-default-resolvers", "someone", "--force"])

        assert exc.value.code != 0
        assert path.read_bytes() == before
        assert str(store) in capsys.readouterr().err

    def test_without_a_store_or_rust_keys_init_still_works(self, config_home):
        """Control: the refusal must key on the other client, not on any config.

        Without this, the tests above would pass for a build where `init`
        refuses every existing config, which breaks `--force` entirely.
        """
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {"username": "someone", "domain": "a.test", "kdf_salt": "ab" * 32}
            )
        )

        rc = cli.main(
            [
                "init",
                "--no-default-resolvers",
                "someone",
                "--domain",
                "b.test",
                "--force",
            ]
        )

        assert rc == 0
        assert yaml.safe_load(path.read_text())["domain"] == "b.test"


class TestAUsernameDoesNotOutweighTheOtherClientsStore:
    """A sibling dmp-rs.sqlite or identities/index.yaml is the other client's.

    `username` used to settle ownership before either was looked at, so a Rust
    CLI home (which writes a username) with its default store beside the
    config was read as ours. Configs this CLI wrote before `kdf_salt` existed
    never have either file beside them, so they are unaffected; the legacy
    test above and the control below pin that.
    """

    def _ours_with_username(self, config_home):
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(yaml.safe_dump({"username": "someone", "domain": "a.test"}))
        return path

    def test_a_sibling_store_refuses_a_config_with_a_username(
        self, config_home, monkeypatch, capsys
    ):
        self._ours_with_username(config_home)
        (config_home / "dmp-rs.sqlite").write_bytes(b"\x33\x71encrypted")
        monkeypatch.setenv("DMP_PASSPHRASE", "x")

        rc = cli.main(["identity", "show"])
        out = capsys.readouterr()

        assert rc != 0
        assert "dmp-rs.sqlite" in out.err
        for leaked in ("public_key", "signing_public_key", "user_id"):
            assert leaked not in out.out

    def test_an_identities_index_refuses_a_config_with_a_username(self, config_home):
        path = self._ours_with_username(config_home)
        (config_home / "identities").mkdir()
        (config_home / "identities" / "index.yaml").write_text("active: someone\n")

        with pytest.raises(cli.ForeignConfigError, match="index.yaml"):
            cli.CLIConfig.load(path)

    def test_an_old_salt_less_config_with_no_store_still_works(
        self, config_home, monkeypatch, capsys
    ):
        """Control: the legacy shape, run through a real command, not just load()."""
        self._ours_with_username(config_home)
        monkeypatch.setenv("DMP_PASSPHRASE", "x")

        rc = cli.main(["identity", "show"])
        out = capsys.readouterr()

        assert rc == 0, out.err
        assert "user_id" in out.out


class TestAnAbsentKeyIsNotAnEmptyOne:
    """The Rust CLI reads a missing `kdf_salt` as "use the SDK default salt".

    Writing `kdf_salt: ''` turns that into Some("") and its KDF then refuses the
    zero-length salt outright, so a Python save broke a working Rust config
    without touching a single value it had set.
    """

    def test_a_save_does_not_introduce_an_empty_kdf_salt(self, config_home):
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(yaml.safe_dump({"username": "someone", "domain": "a.test"}))

        cfg = cli.CLIConfig.load(path)
        cfg.save(path)

        assert "kdf_salt" not in yaml.safe_load(path.read_text())

    def test_a_salt_that_was_there_is_still_updated(self, config_home):
        """Control: suppressing empties must not become "never write this key"."""
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {"username": "someone", "domain": "a.test", "kdf_salt": "00" * 32}
            )
        )

        cfg = cli.CLIConfig.load(path)
        cfg.kdf_salt = "ff" * 32
        cfg.save(path)

        assert yaml.safe_load(path.read_text())["kdf_salt"] == "ff" * 32

    def test_a_fresh_config_still_spells_out_its_defaults(self, config_home):
        """Control: a brand-new config must keep every default key present.

        test_cli.py asserts this too; repeated here because the empty-suppression
        above is exactly what would break it, and the failure would surface in a
        file this change does not touch.
        """
        cli.main(["init", "--no-default-resolvers", "alice", "--endpoint", "http://x"])

        written = yaml.safe_load((config_home / "config.yaml").read_text())

        assert written["cluster_base_domain"] == ""
        assert written["cluster_enabled"] is False
        assert "http_token" in written


def _run(argv):
    """Exit code of a CLI run, whether it returned or called sys.exit.

    Only SystemExit is caught. Anything else escapes and fails the test, which
    is the point for the malformed-config cases: a traceback is the bug.
    """
    try:
        return cli.main(argv)
    except SystemExit as exc:
        return exc.code


def _app_layout(config_home):
    (config_home / "identities" / "someone").mkdir(parents=True)
    (config_home / "identities" / "index.yaml").write_text(
        "active: someone\nidentities:\n- username: someone\n  domain: a.test\n"
    )


class _OneResolver:
    @classmethod
    def discover(cls, hosts, timeout=None):
        return cls()

    def snapshot(self):
        return [{"host": "9.9.9.9"}]


# Every command that tested `path.exists()` itself before loading, so never
# reached the ownership check inside `CLIConfig.load`.
SELF_CHECKING_COMMANDS = [
    ["resolvers", "list"],
    ["resolvers", "discover", "--save"],
    ["cluster", "pin", "00" * 32, "mesh.example.test"],
    ["cluster", "enable"],
    ["cluster", "disable"],
    ["cluster", "fetch"],
    ["cluster", "status"],
    ["bootstrap", "pin", "example.test", "00" * 32],
    ["bootstrap", "fetch"],
    ["bootstrap", "discover", "alice@example.test"],
]


class TestEveryNoConfigCheckAsksWhoseDirectoryItIsFirst:
    """The app's layout has no config.yaml, so "no config" is the wrong answer.

    These commands checked `path.exists()` on their own and printed "run
    `dnsmesh init`" before `CLIConfig.load` could refuse. Following that advice
    is how a split-brain ~/.dmp gets made.
    """

    @pytest.mark.parametrize(
        "argv", SELF_CHECKING_COMMANDS, ids=lambda a: " ".join(a[:2])
    )
    def test_the_app_layout_gets_the_ownership_refusal(
        self, config_home, argv, monkeypatch, capsys
    ):
        _app_layout(config_home)
        monkeypatch.setattr(cli, "ResolverPool", _OneResolver)

        rc = _run(argv)
        err = capsys.readouterr().err

        assert rc != 0
        assert "index.yaml" in err
        assert "dnsmesh init" not in err
        assert not (config_home / "config.yaml").exists()

    def test_an_absent_config_still_says_run_init(self, config_home, capsys):
        """Control: with nobody's state here, init is still the right advice."""
        rc = _run(["cluster", "status"])

        assert rc == 1
        assert "dnsmesh init" in capsys.readouterr().err

    def test_our_own_config_still_reaches_these_commands(self, config_home, capsys):
        """Control: the refusal must key on the other client, not on any config."""
        cli.main(["init", "--no-default-resolvers", "alice", "--domain", "a.test"])

        assert _run(["cluster", "disable"]) == 0
        assert _run(["resolvers", "list"]) == 0


class TestEveryCommandRefusesARustCliConfig:
    """`init` already refuses these; every other command read them as ours.

    A Rust CLI home has a `username`, so the cannot-read-this check passed it,
    and its store lives wherever `db_path` points rather than beside the config,
    so the sibling check passed it too. Measured: `identity show` exited 0,
    wrote verify_pubkey into the Rust config and created prekeys.db and
    intros.db beside it.
    """

    RUST_KEYS = {
        "resolvers": ["9.9.9.9"],
        "publish": {"zone": "a.test", "server": "ns.a.test:53"},
        "cloudflare": {"zone_id": "deadbeef"},
        "kdf_salt_base64": "AAAAAAAAAAAAAAAAAAAAAA==",
        "verifier_spk_hex": "00" * 32,
        "claim_via": ["dmp.other.test"],
    }

    def _rust_home(self, config_home, tmp_path, extra):
        store = tmp_path / "elsewhere" / "dmp-rs.sqlite"
        store.parent.mkdir(exist_ok=True)
        store.write_bytes(b"\x33\x71encrypted")
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        path.write_text(
            yaml.safe_dump(
                {"username": "someone", "domain": "a.test", "kdf_salt": "ab" * 32}
                | extra
            )
        )
        return path, store

    def _assert_untouched(self, config_home, path, before):
        assert path.read_bytes() == before
        assert not (config_home / "prekeys.db").exists()
        assert not (config_home / "intros.db").exists()

    @pytest.mark.parametrize(
        "argv",
        [["identity", "show"], ["identity", "rotate", "--experimental", "--yes"]],
        ids=["show", "rotate"],
    )
    def test_a_full_rust_config_is_refused_and_left_alone(
        self, config_home, tmp_path, argv, monkeypatch, capsys
    ):
        path, store = self._rust_home(config_home, tmp_path, dict(self.RUST_KEYS))
        before = path.read_text()
        # An endpoint, so rotate gets past "no endpoint configured" on its own
        # and the refusal is the only thing that can stop it. Port 9 refuses.
        path.write_text(
            yaml.safe_dump(
                yaml.safe_load(before)
                | {"db_path": str(store), "endpoint": "http://127.0.0.1:9"}
            )
        )
        before = path.read_bytes()
        monkeypatch.setenv("DMP_PASSPHRASE", "x")
        monkeypatch.setenv("DMP_NEW_PASSPHRASE", "y")

        rc = _run(argv)
        out = capsys.readouterr()

        assert rc != 0
        assert str(store) in out.err
        self._assert_untouched(config_home, path, before)
        assert "user_id" not in out.out

    @pytest.mark.parametrize("key", sorted(RUST_KEYS) + ["db_path"])
    def test_any_one_rust_only_key_is_enough(
        self, config_home, tmp_path, key, monkeypatch, capsys
    ):
        value = self.RUST_KEYS.get(key, "relative/dmp-rs.sqlite")
        path, _ = self._rust_home(config_home, tmp_path, {key: value})
        before = path.read_bytes()
        monkeypatch.setenv("DMP_PASSPHRASE", "x")

        rc = _run(["identity", "show"])

        assert rc != 0
        assert key in capsys.readouterr().err
        self._assert_untouched(config_home, path, before)


class TestAMalformedConfigIsAMessageNotATraceback:
    def _make(self, config_home, tmp_path, kind):
        config_home.mkdir(parents=True, exist_ok=True)
        path = config_home / "config.yaml"
        if kind == "directory":
            path.mkdir()
        elif kind == "non-utf8":
            path.write_bytes(b"username: \xff\xfe\x00\n")
        elif kind == "dangling-symlink":
            path.symlink_to(tmp_path / "gone" / "config.yaml")
        elif kind == "bad-yaml":
            path.write_text("username: [unclosed\n")
        elif kind == "not-a-mapping":
            path.write_text("- just\n- a list\n")
        return path

    @pytest.mark.parametrize(
        "kind",
        ["directory", "non-utf8", "dangling-symlink", "bad-yaml", "not-a-mapping"],
    )
    @pytest.mark.parametrize(
        "argv",
        [
            ["identity", "show"],
            ["resolvers", "list"],
            ["init", "--no-default-resolvers", "x", "--force"],
        ],
        ids=["identity show", "resolvers list", "init --force"],
    )
    def test_it_exits_non_zero_and_names_the_file(
        self, config_home, tmp_path, kind, argv, monkeypatch, capsys
    ):
        path = self._make(config_home, tmp_path, kind)
        monkeypatch.setenv("DMP_PASSPHRASE", "x")

        rc = _run(argv)

        assert rc not in (0, None)
        assert str(path) in capsys.readouterr().err
        # Nothing written through the link either.
        assert not (tmp_path / "gone").exists()
