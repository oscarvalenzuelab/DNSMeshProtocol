"""The weekly lockfile refresh pull request gets its checks run (#207).

The refresh opens its pull request with GITHUB_TOKEN, so the pull request is
authored by `github-actions`. The `pull_request` runs of `CI` and `security`
for such a pull request are held for manual approval and never execute: #204
sat for five weeks with both checks reading `action_required`, carrying the
dnspython fix that `security` was red for (#206).

GITHUB_TOKEN can still start a `workflow_dispatch` run, and that run executes
against the branch head and shows on the pull request. So the refresh dispatches
every workflow that gates a pull request, on its own branch, after it pushes.

The set of gates is derived from the workflow files rather than listed here: a
workflow added later with a `pull_request` trigger is a gate the refresh must
also run, and this fails until it does.
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
REFRESH = WORKFLOWS / "lockfile-refresh.yml"
CREATE_PR = "peter-evans/create-pull-request"


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def _triggers(doc: dict) -> dict:
    # PyYAML reads a bare `on:` key as the boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {k: None for k in on}
    return on or {}


def _pr_gates() -> list[Path]:
    return sorted(
        p for p in WORKFLOWS.glob("*.yml") if "pull_request" in _triggers(_load(p))
    )


def _refresh_job() -> dict:
    return _load(REFRESH)["jobs"]["refresh"]


def _steps() -> list[dict]:
    return _refresh_job()["steps"]


def _create_pr_step() -> dict:
    found = [s for s in _steps() if str(s.get("uses", "")).startswith(CREATE_PR)]
    assert len(found) == 1, f"expected one {CREATE_PR} step, found {len(found)}"
    return found[0]


def _dispatch_step() -> dict:
    found = [s for s in _steps() if "gh workflow run" in str(s.get("run", ""))]
    assert (
        len(found) == 1
    ), f"expected one step running `gh workflow run`, found {len(found)}"
    return found[0]


def test_there_are_gates_to_run():
    # A glob that matched nothing would make every test below vacuous.
    names = {p.name for p in _pr_gates()}
    assert {"ci.yml", "security.yml"} <= names


def test_every_gate_can_be_dispatched():
    for path in _pr_gates():
        assert "workflow_dispatch" in _triggers(_load(path)), (
            f"{path.name} gates pull requests but has no workflow_dispatch, so the "
            "lockfile refresh cannot run it on its own pull request"
        )


def test_the_refresh_dispatches_every_gate_on_its_own_branch():
    step = _dispatch_step()
    run = step["run"]
    branch = _create_pr_step()["with"]["branch"]
    for path in _pr_gates():
        assert path.name in run, f"the refresh does not dispatch {path.name}"
    assert "--ref" in run
    assert (
        branch in run or branch in (step.get("env") or {}).values()
    ), f"the dispatch does not target the pull request's branch {branch!r}"


def test_the_dispatch_runs_only_when_the_pull_request_moved():
    create = _create_pr_step()
    step = _dispatch_step()
    assert create.get("id"), "the create-pull-request step needs an id to be read"
    guard = str(step.get("if", ""))
    assert f"steps.{create['id']}.outputs.pull-request-operation" in guard
    assert "created" in guard and "updated" in guard


def test_the_refresh_may_dispatch_workflows():
    perms = _refresh_job().get("permissions", {})
    assert perms.get("actions") == "write"


def test_a_dispatched_gate_files_no_issue():
    # The pull request shows the result. An issue for the same failure is the
    # noise the reporter comments warn teaches people to ignore these issues.
    doc = _load(WORKFLOWS / "security.yml")
    inputs = (_triggers(doc)["workflow_dispatch"] or {}).get("inputs", {})
    assert "gate" in inputs
    assert "inputs.gate" in str(doc["jobs"]["report"]["if"])
    assert "-f gate=true" in _dispatch_step()["run"].replace("--field", "-f")


# A workflow_dispatch run is recorded on the head commit but is left out of the
# pull request's status rollup, which is what the merge box and `gh pr checks`
# read. Measured on the test refresh pull request #241: CI and security both
# executed and passed on its head, and the rollup listed only the CLA check,
# reading SUCCESS. So the verdict is carried onto the pull request as commit
# statuses, which the rollup does include.


def _gate_job() -> dict:
    jobs = _load(REFRESH)["jobs"]
    assert "gate" in jobs, "lockfile-refresh.yml has no `gate` job"
    return jobs["gate"]


def test_the_dispatch_marks_every_gate_pending_on_the_head():
    # Pending until a verdict lands, so a gate job that never finishes leaves
    # the pull request visibly unfinished instead of green on the CLA alone.
    run = _dispatch_step()["run"]
    assert "/statuses/" in run and "pending" in run
    assert "pull-request-head-sha" in str(_dispatch_step().get("env", {}))


def test_the_gate_job_waits_for_every_gate_and_posts_its_verdict():
    job = _gate_job()
    assert "refresh" in job["needs"]
    assert job.get("permissions", {}).get("statuses") == "write"
    body = "\n".join(str(s.get("run", "")) for s in job["steps"])
    for path in _pr_gates():
        assert path.name in body, f"the gate job does not wait for {path.name}"
    assert "gh run watch" in body
    assert "/statuses/" in body
    for state in ("success", "failure", "error"):
        assert state in body, f"the gate job never posts a {state!r} status"


def test_the_gate_job_runs_only_when_there_is_a_pull_request_to_gate():
    guard = str(_gate_job().get("if", ""))
    assert "needs.refresh.outputs" in guard
    outputs = _refresh_job().get("outputs", {})
    assert "head-sha" in outputs and "operation" in outputs
