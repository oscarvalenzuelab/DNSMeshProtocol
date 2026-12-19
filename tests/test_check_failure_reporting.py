"""The docs-site workflow reports its own failures, at a bounded cadence (#179).

`pages.yml` runs on a 30-minute cron. It used to sit in EXEMPT in
`scripts/check_failure_reporting.py`, so a failing deploy filed nothing. It now
has a reporter that opens one issue on the first failure, stays quiet while the
workflow keeps failing, and closes the issue with one comment when it recovers.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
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


# ---------------------------------------------------------------------------
# The action's own script, run against a stub `gh`. The tests above read YAML
# only, so they would still pass if the branch that honours
# `comment-while-failing` were deleted. These run the real bash.
# ---------------------------------------------------------------------------

WF_FILE = ".github/workflows/pages.yml"
OPEN_BODY = (
    f"<!-- report-ci-failure: {WF_FILE} -->\n"
    "<!-- report-ci-failure-run: 5 -->\n\nstill red"
)

STUB_GH = r"""#!/usr/bin/env bash
# Records every call, one line each, and answers the few the action makes.
printf '%s\n' "$*" >> "$GH_LOG"
case "$1 $2" in
  "label list") echo ci-failure ;;
  "issue list") cat "$GH_LISTING" ;;
  "issue view") cat "$GH_BODY" ;;
  "repo view")  echo main ;;
esac
exit 0
"""


def _run_action(tmp_path, comment_while_failing):
    action = yaml.safe_load(ACTION.read_text())
    script = action["runs"]["steps"][0]["run"]
    assert "${{" not in script, "the runner would substitute this; the test cannot"

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(STUB_GH)
    gh.chmod(0o755)
    (tmp_path / "script.sh").write_text(script)
    (tmp_path / "listing.json").write_text(
        json.dumps([{"number": 42, "body": OPEN_BODY}])
    )
    (tmp_path / "body.txt").write_text(OPEN_BODY)
    log = tmp_path / "gh.log"
    log.write_text("")

    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "GH_LOG": str(log),
        "GH_LISTING": str(tmp_path / "listing.json"),
        "GH_BODY": str(tmp_path / "body.txt"),
        "NEEDS": json.dumps(
            {"build": {"result": "failure"}, "deploy": {"result": "skipped"}}
        ),
        "WORKFLOW": "Deploy docs site to GitHub Pages",
        "WORKFLOW_REF": f"owner/repo/{WF_FILE}@refs/heads/main",
        "LABEL": "ci-failure",
        "TRIAGE_LABELS": "bug,P2",
        "COMMENT_WHILE_FAILING": comment_while_failing,
        "GH_TOKEN": "unused",
        "REPO": "owner/repo",
        "RUN_URL": "https://example.invalid/run/7",
        "EVENT": "schedule",
        "RUN_NUMBER": "7",
        "REF": "main",
    }
    result = subprocess.run(
        ["bash", "-e", str(tmp_path / "script.sh")],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    calls = log.read_text().splitlines()
    return result, calls


needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("jq") is None,
    reason="the action's script needs bash and jq",
)


@needs_tools
def test_quiet_mode_does_not_comment_on_an_open_issue(tmp_path):
    result, calls = _run_action(tmp_path, "false")
    assert result.returncode == 0, result.stdout + result.stderr
    # It found the open issue (so this is the repeat-failure path, not a first
    # failure), still moved the run marker, and posted nothing.
    assert any(c.startswith("issue list") for c in calls), calls
    assert not any(c.startswith("issue comment") for c in calls), calls
    assert not any(c.startswith("issue create") for c in calls), calls
    assert any(c.startswith("issue edit 42") for c in calls), calls


@needs_tools
def test_default_mode_comments_on_an_open_issue(tmp_path):
    result, calls = _run_action(tmp_path, "true")
    assert result.returncode == 0, result.stdout + result.stderr
    assert any(c.startswith("issue comment 42") for c in calls), calls
    assert not any(c.startswith("issue create") for c in calls), calls


@needs_tools
def test_an_unrecognised_mode_refuses_before_touching_issues(tmp_path):
    result, calls = _run_action(tmp_path, "flase")
    assert result.returncode != 0
    assert not any(c.startswith("issue") for c in calls), calls
