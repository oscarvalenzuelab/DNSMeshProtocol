import pytest

from dmp.server.node import DMPNodeConfig
from dmp.server.wall_policy import WallPolicy


def test_defaults():
    p = WallPolicy.from_env({})
    assert p.posting == "everyone"
    assert p.posters == frozenset()
    assert p.max_chars == 280
    assert p.daily_limit == 20
    assert p.max_age_seconds == 2592000
    assert p.feed_size == 50


def test_list_policy():
    p = WallPolicy.from_env(
        {"DMP_WALL_POSTING": "list", "DMP_WALL_POSTERS": "Alice, bob"}
    )
    assert p.may_post("alice")
    assert p.may_post("BOB")
    assert not p.may_post("carol")


def test_nobody_policy_refuses_everyone():
    p = WallPolicy.from_env({"DMP_WALL_POSTING": "nobody", "DMP_WALL_POSTERS": "a"})
    assert not p.may_post("a")
    assert not p.may_post("anyone")


def test_everyone_policy_allows_anyone():
    assert WallPolicy.from_env({}).may_post("whoever")


@pytest.mark.parametrize(
    "var,val",
    [
        ("DMP_WALL_POSTING", "sometimes"),
        ("DMP_WALL_FEED_SIZE", "0"),
        ("DMP_WALL_MAX_CHARS", "abc"),
        ("DMP_WALL_DAILY_LIMIT", "-1"),
        ("DMP_WALL_MAX_AGE_SECONDS", "0"),
    ],
)
def test_bad_values_name_the_variable(var, val):
    with pytest.raises(ValueError) as e:
        WallPolicy.from_env({var: val})
    assert var in str(e.value)


def test_public_dict_remaining():
    p = WallPolicy.from_env({})
    d = p.public_dict("alice", 3)
    assert d == {
        "posting": "everyone",
        "allowed": True,
        "max_chars": 280,
        "daily_limit": 20,
        "remaining": 17,
        "max_age_seconds": 2592000,
        "feed_size": 50,
    }
    d = p.public_dict(None, None)
    assert d["allowed"] is None and d["remaining"] is None


def test_public_dict_remaining_never_negative():
    assert WallPolicy.from_env({}).public_dict("a", 99)["remaining"] == 0


def test_node_config_reads_wall_env(monkeypatch):
    monkeypatch.setenv("DMP_WALL_FEED_SIZE", "10")
    monkeypatch.setenv("DMP_DB_PATH", "/tmp/x/dmp.db")
    monkeypatch.delenv("DMP_WALL_DB_PATH", raising=False)
    monkeypatch.delenv("DMP_WALL_BLOCKLIST_PATH", raising=False)
    cfg = DMPNodeConfig.from_env()
    assert cfg.wall_policy.feed_size == 10
    assert cfg.wall_db_path is None
    assert cfg.wall_blocklist_path is None


def test_node_config_wall_paths_override(monkeypatch):
    monkeypatch.setenv("DMP_WALL_DB_PATH", "/w/wall.db")
    monkeypatch.setenv("DMP_WALL_BLOCKLIST_PATH", "/w/block.txt")
    cfg = DMPNodeConfig.from_env()
    assert cfg.wall_db_path == "/w/wall.db"
    assert cfg.wall_blocklist_path == "/w/block.txt"


def test_cli_node_keeps_wall_policy_a_policy(monkeypatch):
    import argparse

    import dmp.server.node as node_mod
    from dmp.cli import cmd_node

    seen = {}

    class FakeNode:
        def __init__(self, config):
            seen["config"] = config

        def start(self):
            pass

        def wait(self):
            pass

    monkeypatch.setattr(node_mod, "DMPNode", FakeNode)
    args = argparse.Namespace(db_path="/x/dmp.db", dns_port=0, http_port=0)
    assert cmd_node(args) == 0
    assert isinstance(seen["config"].wall_policy, WallPolicy)
    assert seen["config"].db_path == "/x/dmp.db"


def test_wall_db_path_unset_until_use(monkeypatch):
    monkeypatch.delenv("DMP_WALL_DB_PATH", raising=False)
    assert DMPNodeConfig.from_env().wall_db_path is None


def test_default_wall_db_path_follows_db_path():
    from dmp.server.node import _default_wall_db_path

    assert _default_wall_db_path("/x/dmp.db") == "/x/dmp_wall.db"


def test_list_policy_with_no_posters_warns(caplog):
    import logging

    with caplog.at_level(logging.WARNING):
        WallPolicy.from_env({"DMP_WALL_POSTING": "list"})
    assert "nobody can post" in caplog.text


def test_max_chars_above_hard_ceiling_refused():
    from dmp.core.wall import MAX_CHARS_HARD

    assert WallPolicy.from_env({"DMP_WALL_MAX_CHARS": str(MAX_CHARS_HARD)})
    with pytest.raises(ValueError) as e:
        WallPolicy.from_env({"DMP_WALL_MAX_CHARS": str(MAX_CHARS_HARD + 1)})
    assert "DMP_WALL_MAX_CHARS" in str(e.value)
    assert str(MAX_CHARS_HARD) in str(e.value)
    with pytest.raises(ValueError):
        WallPolicy(max_chars=MAX_CHARS_HARD + 1)
