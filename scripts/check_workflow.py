#!/usr/bin/env python3
from __future__ import annotations

import re
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github/workflows"
# Must equal the largest timeout-minutes across the workflows in .github/workflows.
MAX_TIMEOUT_MINUTES = 45
PYTHON = "3.12.12"
NODE = "22.22.0"
UV = "0.9.8"
BUBBLEWRAP = "0.9.0-1build1"
LIBURING_DEV = "2.5-1build1"
LINUX_SANDBOX_COMMAND = f"""sudo apt-get update
sudo apt-get install --yes --no-install-recommends bubblewrap={BUBBLEWRAP} liburing-dev={LIBURING_DEV}
sudo chown root:root /usr/bin/bwrap
sudo chmod 4755 /usr/bin/bwrap
test "$(stat -c '%u:%g %a' /usr/bin/bwrap)" = "0:0 4755"
if findmnt -no OPTIONS -T /usr/bin/bwrap | grep -Eq '(^|,)nosuid(,|$)'; then
  echo 'bubblewrap setuid is disabled by a nosuid mount' >&2
  exit 1
fi"""
ACTIONS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/setup-node": "8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
    "astral-sh/setup-uv": "36300bab3f61b84e19f32b6bd26b7897f3c7e951",
}
DOCS_COMMANDS = [
    "python3 -m pip install --disable-pip-version-check --no-cache-dir --requirement requirements-docs.txt",
    "python3 scripts/check_workflow.py",
    "python3 scripts/check_docs.py",
    "python3 -m py_compile scripts/check_docs.py scripts/check_workflow.py",
    "python3 -m pytest tests/scripts/test_check_docs.py tests/scripts/test_check_workflow.py -q",
]
CONTRACT_COMMANDS = [
    "uv sync --project contract --frozen",
    "uv run --project contract --frozen foundation-contract generate --source docs/design/foundation/wire-contract.md --output contract/generated --provenance-output contract/provenance/wire-source.json --check",
    "uv run --project contract --frozen foundation-contract validate --catalog contract/generated/catalog.json --source docs/design/foundation/wire-contract.md --provenance contract/provenance/wire-source.json",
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
SDK_NODE_COMMANDS = [
    "npm ci --prefix sdks/typescript",
    "npm run build --prefix sdks/typescript",
    "npm ci --prefix sdks/node",
    "npm run typecheck --prefix sdks/node",
    "npm test --prefix sdks/node",
    "npm run build --prefix sdks/node",
    "node sdks/node/examples/runtime-bootstrap.mjs",
    "npm pack ./sdks/node --dry-run",
]
CONFORMANCE_COMMANDS = [
    "uv sync --project conformance --frozen",
    LINUX_SANDBOX_COMMAND,
    "uv run --project conformance --frozen pytest conformance/tests",
    "bash conformance/run-l0.sh",
    "bash conformance/check-isolation.sh --policy-stage S05-06",
]
CORE_COMMANDS = [
    "uv sync --project core --frozen",
    "bash core/scripts/ci.sh --skip-sync",
]
PORTAL_COMMANDS = [
    "uv sync --project core --frozen",
    "npm ci --prefix sdks/typescript",
    "npm run build --prefix sdks/typescript",
    "npm ci --prefix sdks/node",
    "npm run build --prefix sdks/node",
    "npm ci --prefix portal/bff",
    "npm run typecheck --prefix portal/bff",
    "bash portal/bff/scripts/ci.sh --skip-sync",
]
INTEGRATION_COMMANDS = [
    "uv sync --project core --frozen",
    "uv sync --project api --frozen",
    "uv sync --project integration --frozen",
    "npm ci --prefix sdks/typescript",
    "npm run build --prefix sdks/typescript",
    "npm ci --prefix sdks/node",
    "npm run build --prefix sdks/node",
    "npm ci --prefix portal/bff",
    "npm run typecheck --prefix portal/bff",
    "bash integration/scripts/ci.sh --skip-sync",
]
WORKFLOWS = {
    "docs.yml": {"docs": DOCS_COMMANDS},
    "sdk-node.yml": {"sdk-node": SDK_NODE_COMMANDS},
    "core.yml": {"core": CORE_COMMANDS},
    "portal.yml": {"portal": PORTAL_COMMANDS},
    "integration.yml": {"integration": INTEGRATION_COMMANDS},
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


def step_with(name: str, step: dict, action: str) -> dict:
    # An empty `with:` block parses as None; reading it as a mapping would raise AttributeError
    # instead of reporting the invalid workflow.
    settings = step.get("with", {})
    require(isinstance(settings, dict), f"{name}: {action} with must be a mapping: {settings!r}")
    return settings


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
    checkout_with = step_with(name, checkout[0], "checkout")
    require(checkout_with.get("persist-credentials") is False, f"{name}: checkout credentials must not persist")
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
        settings = step_with(name, python_steps[0], "setup-python")
        require(settings.get("python-version") == PYTHON, f"{name}: Python {PYTHON} is required")
        require(settings.get("check-latest") is False, f"{name}: Python version must not float")
    if node_steps:
        settings = step_with(name, node_steps[0], "setup-node")
        require(settings.get("node-version") == NODE, f"{name}: Node {NODE} is required")
        require(settings.get("check-latest") is False, f"{name}: Node version must not float")
    if uv_steps:
        settings = step_with(name, uv_steps[0], "setup-uv")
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


def main() -> None:
    actual = {path.name for path in WORKFLOW_DIR.iterdir() if path.suffix in {".yml", ".yaml"}}
    require(actual == set(WORKFLOWS), f"unvalidated workflow set: {sorted(actual)}")
    for filename, jobs in WORKFLOWS.items():
        check_workflow(WORKFLOW_DIR / filename, jobs)
    print(f"Workflow checks passed: {', '.join(sorted(actual))}; jobs={sum(map(len, WORKFLOWS.values()))}")


if __name__ == "__main__":
    main()
