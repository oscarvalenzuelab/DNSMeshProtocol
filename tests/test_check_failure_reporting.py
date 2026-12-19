"""The docs-site workflow reports its own failures, at a bounded cadence (#179).

`pages.yml` runs on a 30-minute cron. It used to sit in EXEMPT in
`scripts/check_failure_reporting.py`, so a failing deploy filed nothing. It now
has a reporter that opens one issue on the first failure, stays quiet while the
workflow keeps failing, and closes the issue with one comment when it recovers.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_failure_reporting.py"
PAGES = ROOT / ".github" / "workflows" / "pages.yml"
ACTION = ROOT / ".github" / "actions" / "report-ci-failure" / "action.yml"


@pytest.fixture()
def checker(monkeypatch):
    # The script reads `.github/workflows` relative to the working directory.
    monkeypatch.chdir(ROOT)
    spec = importlib.util.spec_from_file_location("check_failure_reporting", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["check_failure_reporting"] = module
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop("check_failure_reporting", None)


def _reporter_step(doc):
    for job in doc["jobs"].values():
        for step in job.get("steps") or []:
            if step.get("uses") == "./.github/actions/report-ci-failure":
                return job, step
    return None, None


def test_pages_is_no_longer_exempt(checker):
    assert "pages.yml" not in checker.EXEMPT


def test_pages_has_a_reporter_that_passes_the_check(checker):
    doc = yaml.safe_load(PAGES.read_text())
    assert checker.reporter_jobs(doc), "pages.yml has no reporter job"
    assert checker.check(Path(".github/workflows/pages.yml")) == []


def test_pages_reporter_watches_the_deploy(checker):
    doc = yaml.safe_load(PAGES.read_text())
    job, _ = _reporter_step(doc)
    assert job is not None
    # `build` matters as well as `deploy`: a failed build leaves `deploy`
    # SKIPPED, and the action does not count a skipped job as a failure.
    assert set(job["needs"]) == {"build", "deploy"}


def test_pages_reporter_is_quiet_while_still_failing(checker):
    doc = yaml.safe_load(PAGES.read_text())
    _, step = _reporter_step(doc)
    assert step is not None
    assert str(step["with"].get("comment-while-failing")).lower() == "false"


def test_the_action_declares_the_quiet_input():
    # An input the action does not declare is only a warning in the run log, so
    # a misspelt or missing input would quietly fall back to commenting on
    # every failing run: the flood this input exists to stop.
    action = yaml.safe_load(ACTION.read_text())
    declared = action["inputs"]["comment-while-failing"]
    assert str(declared.get("default")).lower() == "true"
    script = action["runs"]["steps"][0]["run"]
    assert "COMMENT_WHILE_FAILING" in script
    env = action["runs"]["steps"][0]["env"]
    assert env["COMMENT_WHILE_FAILING"] == "${{ inputs.comment-while-failing }}"


def test_the_checker_passes_and_names_what_it_does_not_check(checker, capsys):
    assert checker.main() == 0
    out = capsys.readouterr().out
    assert "pages.yml" in out.split("Reporting their own failures:")[1].splitlines()[0]
    assert "not checked:" in out
