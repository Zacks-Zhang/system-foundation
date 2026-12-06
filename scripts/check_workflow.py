#!/usr/bin/env python3
from __future__ import annotations

import os
import re
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github/workflows"
GITEA_WORKFLOW_DIR = ROOT / ".gitea/workflows"
# Must equal the largest timeout-minutes across the workflows in .github/workflows.
MAX_TIMEOUT_MINUTES = 20
PYTHON = "3.12.12"
NODE = "22.22.0"
UV = "0.9.8"
ACTIONS = {
    "actions/checkout": "11bd71901bbe5b1630ceea73d27597364c9af683",
    "actions/setup-python": "a26af69be951a213d495a4c3e4e4022e16d87065",
    "actions/setup-node": "49933ea5288caeca8642d1e84afbd3f7d6820020",
    "astral-sh/setup-uv": "b75a909f75acd358c2196fb9a5f1299a9a8868a4",
}
DOCS_COMMANDS = [
    "python3 -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt",
    "python3 scripts/check_workflow.py",
    "python3 scripts/check_docs.py",
    "python3 -m py_compile scripts/check_docs.py scripts/check_workflow.py",
    "python3 -m pytest tests/scripts/test_check_workflow.py -q",
]
CONTRACT_COMMANDS = [
    "uv sync --project contract --frozen",
    "uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --check",
    "uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json",
    "uv run --project contract --frozen pytest contract/tests",
]
PYTHON_COMMANDS = [
    "uv sync --project sdks/python --frozen",
    "uv run --project sdks/python --frozen foundation-sdk-generate --catalog contract/generated/catalog.json --check",
    "uv run --project sdks/python --frozen pytest sdks/python/tests",
    'uv build --project sdks/python --out-dir "${RUNNER_TEMP}/python-dist"',
]
TYPESCRIPT_COMMANDS = [
    "npm ci --prefix sdks/typescript",
    "npm run generate:check --prefix sdks/typescript",
    "npm run typecheck --prefix sdks/typescript",
    "npm test --prefix sdks/typescript",
    "npm run build --prefix sdks/typescript",
    "node sdks/typescript/scripts/check-package.mjs",
]
CONFORMANCE_COMMANDS = [
    "uv sync --project conformance --frozen",
    "uv run --project conformance --frozen pytest conformance/tests",
    "bash conformance/run-l0.sh",
    "bash conformance/check-isolation.sh",
]
WORKFLOWS = {
    "docs.yml": {"docs": DOCS_COMMANDS},
    "ci.yml": {
        "contract": CONTRACT_COMMANDS,
        "python": PYTHON_COMMANDS,
        "typescript": TYPESCRIPT_COMMANDS,
        "conformance": CONFORMANCE_COMMANDS,
    },
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def action_steps(job: dict, repository: str) -> list[dict]:
    prefix = repository + "@"
    return [step for step in job["steps"] if step.get("uses", "").startswith(prefix)]


def check_job(name: str, job: dict, commands: list[str]) -> None:
    require(job.get("runs-on") == "ubuntu-24.04", f"{name}: ubuntu-24.04 is required for the pinned toolchains")
    timeout = job.get("timeout-minutes")
    require(not isinstance(timeout, bool), f"{name}: timeout-minutes must be an integer: {timeout}")
    require(isinstance(timeout, int) and 0 < timeout <= MAX_TIMEOUT_MINUTES, f"{name}: invalid timeout")
    require("continue-on-error" not in job, f"{name}: job errors must fail the check")
    require(job.get("permissions", {"contents": "read"}) == {"contents": "read"}, f"{name}: excessive permissions")
    steps = job.get("steps")
    require(isinstance(steps, list) and steps, f"{name}: steps are required")
    for step in steps:
        require("continue-on-error" not in step, f"{name}: step errors must fail the check")
        uses = step.get("uses")
        if uses is None:
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})", uses)
        require(match is not None, f"{name}: action must use a full commit SHA: {uses}")
        repository, sha = match.groups()
        require(ACTIONS.get(repository) == sha, f"{name}: unverified action pin: {uses}")
    checkout = action_steps(job, "actions/checkout")
    require(len(checkout) == 1, f"{name}: exactly one checkout is required")
    require(checkout[0].get("with", {}).get("persist-credentials") is False, f"{name}: checkout credentials must not persist")
    python_steps = action_steps(job, "actions/setup-python")
    node_steps = action_steps(job, "actions/setup-node")
    uv_steps = action_steps(job, "astral-sh/setup-uv")
    uses_python = any("python" in command or command.startswith("uv ") for command in commands)
    uses_node = any("npm" in command or "node " in command or "conformance" in command for command in commands)
    uses_uv = any(command.startswith("uv ") for command in commands)
    require(len(python_steps) == int(uses_python), f"{name}: Python setup mismatch")
    require(len(node_steps) == int(uses_node), f"{name}: Node setup mismatch")
    require(len(uv_steps) == int(uses_uv), f"{name}: uv setup mismatch")
    if python_steps:
        settings = python_steps[0].get("with", {})
        require(settings.get("python-version") == PYTHON, f"{name}: Python {PYTHON} is required")
        require(settings.get("check-latest") is False, f"{name}: Python version must not float")
    if node_steps:
        settings = node_steps[0].get("with", {})
        require(settings.get("node-version") == NODE, f"{name}: Node {NODE} is required")
        require(settings.get("check-latest") is False, f"{name}: Node version must not float")
    if uv_steps:
        settings = uv_steps[0].get("with", {})
        require(settings.get("version") == UV, f"{name}: uv {UV} is required")
        require(settings.get("enable-cache") is False, f"{name}: uv cache must not affect reproducibility")
    actual_commands = [step.get("run", "").strip() for step in steps if "run" in step]
    require(actual_commands == commands, f"{name}: commands differ from the required local validation")


def check_workflow(path: Path, expected_jobs: dict[str, list[str]]) -> None:
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    require(isinstance(data, dict), f"{path.name}: root must be a mapping")
    triggers = data.get("on", data.get(True))
    require(isinstance(triggers, dict), f"{path.name}: triggers must be a mapping")
    require(triggers.get("push", {}).get("branches") == ["main"], f"{path.name}: push must target main")
    require("pull_request" in triggers, f"{path.name}: pull_request is required")
    require("workflow_dispatch" in triggers, f"{path.name}: workflow_dispatch is required")
    require("pull_request_target" not in triggers, f"{path.name}: pull_request_target is forbidden")
    for trigger in (triggers.get("push"), triggers.get("pull_request")):
        require(not isinstance(trigger, dict) or not ({"paths", "paths-ignore"} & set(trigger)), f"{path.name}: path skipping is forbidden")
    require(data.get("permissions") == {"contents": "read"}, f"{path.name}: contents must be the only permission and read-only")
    concurrency = data.get("concurrency", {})
    require(concurrency.get("cancel-in-progress") is True, f"{path.name}: stale runs must be cancelled")
    group = concurrency.get("group", "")
    require(all(value in group for value in ("github.workflow", "github.event.pull_request.number", "github.ref")), f"{path.name}: invalid concurrency group")
    require("secrets." not in text, f"{path.name}: secrets are forbidden")
    jobs = data.get("jobs")
    require(isinstance(jobs, dict) and set(jobs) == set(expected_jobs), f"{path.name}: jobs differ from the validation contract")
    for name, commands in expected_jobs.items():
        check_job(f"{path.name}:{name}", jobs[name], commands)


def list_tree(directory: Path) -> list[str]:
    # iterdir() raises on unreadable directories; glob() would silently return nothing.
    entries = []
    for path in directory.iterdir():
        entries.append(path.relative_to(ROOT).as_posix())
        if path.is_dir():
            entries.extend(list_tree(path))
    return entries


def check_gitea_workflows() -> None:
    reason = ".gitea/workflows must not exist: Gitea Actions reads it instead of .github/workflows and would skip every validated workflow"
    try:
        is_symlink = GITEA_WORKFLOW_DIR.is_symlink()
        exists = GITEA_WORKFLOW_DIR.exists()
        if not is_symlink and not exists:
            return
        if is_symlink and not exists:
            detail = "it is a dangling symbolic link"
        elif not GITEA_WORKFLOW_DIR.is_dir():
            kind = "regular file" if GITEA_WORKFLOW_DIR.is_file() else "non-directory"
            detail = f"it is a symbolic link to a {kind}" if is_symlink else f"it is a {kind}"
        else:
            if os.access(GITEA_WORKFLOW_DIR, os.R_OK) and not os.access(GITEA_WORKFLOW_DIR, os.R_OK | os.X_OK):
                raise ValueError(f"{reason}: cannot read its contents (missing search permission: {GITEA_WORKFLOW_DIR})")
            try:
                detail = ", ".join(sorted(list_tree(GITEA_WORKFLOW_DIR))) or "the directory is empty"
            except OSError as error:
                raise ValueError(f"{reason}: cannot read its contents ({error})") from None
    except OSError as error:
        raise ValueError(f"{reason}: cannot inspect the path ({error})") from None
    raise ValueError(f"{reason}: {detail}")


def main() -> None:
    check_gitea_workflows()
    actual = {path.name for path in WORKFLOW_DIR.iterdir() if path.suffix in {".yml", ".yaml"}}
    require(actual == set(WORKFLOWS), f"unvalidated workflow set: {sorted(actual)}")
    for filename, jobs in WORKFLOWS.items():
        check_workflow(WORKFLOW_DIR / filename, jobs)
    print(f"Workflow checks passed: {', '.join(sorted(actual))}; jobs={sum(map(len, WORKFLOWS.values()))}")


if __name__ == "__main__":
    main()
