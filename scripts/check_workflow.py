#!/usr/bin/env python3
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github/workflows"
# Must equal the largest timeout-minutes across the workflows in .github/workflows.
MAX_TIMEOUT_MINUTES = 20
PYTHON = "3.12.12"
NODE = "22.22.0"
UV = "0.9.8"
PR_AGENT_REPOSITORY = "the-pr-agent/pr-agent"
PR_AGENT_SHA = "e673a02076ce09a4726c3d0c3cc85780e59ca52b"
ACTIONS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/setup-node": "8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
    "astral-sh/setup-uv": "36300bab3f61b84e19f32b6bd26b7897f3c7e951",
    PR_AGENT_REPOSITORY: PR_AGENT_SHA,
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

AI_REVIEW_WORKFLOW = "ai-pr-review.yml"
QUALITY_NIGHTLY_WORKFLOW = "quality-nightly.yml"
AI_ALLOWED_SECRETS = {"OPENAI_API_KEY", "GITHUB_TOKEN"}
AI_JOB_CONDITION = """github.event.sender.type != 'Bot' &&
(
  (
    github.event_name == 'pull_request_target' &&
    github.event.pull_request.draft == false &&
    github.event.pull_request.head.repo.full_name == github.repository
  ) ||
  (
    github.event_name == 'issue_comment' &&
    github.event.issue.pull_request &&
    (
      github.event.comment.author_association == 'OWNER' ||
      github.event.comment.author_association == 'MEMBER' ||
      github.event.comment.author_association == 'COLLABORATOR'
    )
  )
)"""
AI_VERIFY_SCRIPT = """eligible=true
if [ "$GITHUB_EVENT_NAME" = "issue_comment" ]; then
  pr_repo="$(gh api "repos/${GITHUB_REPOSITORY}/pulls/${PR_NUMBER}" --jq '.head.repo.full_name')"
  if [ "$pr_repo" != "$GITHUB_REPOSITORY" ]; then
    eligible=false
  fi
fi
printf 'eligible=%s\\n' "$eligible" >> "$GITHUB_OUTPUT"
if [ "$eligible" != "true" ]; then
  echo "::notice::Skipping AI Review for a pull request outside this repository."
fi"""
AI_CONFIG_SCRIPT = """echo "has_openai_api_key=$HAS_OPENAI_API_KEY" >> "$GITHUB_OUTPUT"
if [ "$HAS_OPENAI_API_KEY" != "true" ]; then
  echo "::notice::OPENAI_API_KEY is not configured; skipping AI Review."
fi"""
NIGHTLY_RESULTS_SCRIPT = """uv run --project contract --frozen mutmut results
results="$(uv run --project contract --frozen mutmut results --all true)"
printf '%s\\n' "$results"
if ! printf '%s\\n' "$results" | grep -Eq ': (killed|survived|timeout|suspicious)$'; then
  echo "::error::Mutation testing did not execute any mutants."
  exit 1
fi"""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def normalize_expression(value: Any, label: str) -> str:
    require(isinstance(value, str), f"{label} must be an expression string")
    return " ".join(value.split())


def normalize_script(value: Any, label: str) -> str:
    require(isinstance(value, str), f"{label} must be a shell script string")
    return "\n".join(line.rstrip() for line in value.strip().splitlines())


def walk_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from walk_strings(key)
            yield from walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from walk_strings(item)


def require_exact(value: Any, expected: Any, label: str) -> None:
    require(value == expected, f"{label} differs from the trusted contract")


def check_pinned_action(name: str, uses: Any) -> tuple[str, str]:
    require(isinstance(uses, str), f"{name}: action uses must be a string")
    match = re.fullmatch(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([0-9a-f]{40})", uses)
    require(match is not None, f"{name}: action must use a full commit SHA: {uses}")
    repository, sha = match.groups()
    require(ACTIONS.get(repository) == sha, f"{name}: unverified action pin: {uses}")
    return repository, sha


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
        if uses is not None:
            check_pinned_action(name, uses)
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


def trigger_key(data: dict) -> str | bool:
    if "on" in data:
        return "on"
    require(True in data, "workflow triggers are required")
    return True


def check_secret_names(name: str, data: dict) -> None:
    names: set[str] = set()
    for text in walk_strings(data):
        names.update(re.findall(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)", text))
    forbidden = names - AI_ALLOWED_SECRETS
    require(not forbidden, f"{name}: forbidden Secret reference: {sorted(forbidden)}")


def check_ai_pr_review(path: Path) -> None:
    name = path.name
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    require(isinstance(data, dict), f"{name}: root must be a mapping")
    key = trigger_key(data)
    require(set(data) == {"name", key, "permissions", "concurrency", "jobs"}, f"{name}: root fields differ from the trusted contract")
    require(data["name"] == "AI PR Review", f"{name}: name differs from the trusted contract")
    require_exact(
        data[key],
        {
            "pull_request_target": {"types": ["opened", "reopened", "synchronize", "ready_for_review"]},
            "issue_comment": {"types": ["created"]},
        },
        f"{name}: triggers",
    )
    require_exact(
        data.get("permissions"),
        {"contents": "read", "issues": "write", "pull-requests": "write"},
        f"{name}: permissions",
    )
    require_exact(
        data.get("concurrency"),
        {
            "group": "ai-pr-review-${{ github.repository }}-${{ github.event.pull_request.number || github.event.issue.number }}",
            "cancel-in-progress": True,
        },
        f"{name}: concurrency",
    )
    check_secret_names(name, data)
    jobs = data.get("jobs")
    require(isinstance(jobs, dict) and set(jobs) == {"review"}, f"{name}: jobs differ from the trusted contract")
    job = jobs["review"]
    require(isinstance(job, dict), f"{name}:review must be a mapping")
    require(set(job) == {"if", "runs-on", "timeout-minutes", "steps"}, f"{name}:review fields differ from the trusted contract")
    require(
        normalize_expression(job["if"], f"{name}:review if") == normalize_expression(AI_JOB_CONDITION, "trusted AI condition"),
        f"{name}:review: eligibility condition differs from the trusted same-repository, non-draft, non-Bot contract",
    )
    require(job["runs-on"] == "ubuntu-24.04", f"{name}:review: ubuntu-24.04 is required")
    require(job["timeout-minutes"] == 20 and not isinstance(job["timeout-minutes"], bool), f"{name}:review: timeout-minutes must be 20")
    steps = job.get("steps")
    require(isinstance(steps, list) and len(steps) == 3, f"{name}:review: exactly three trusted steps are required")
    require(all(isinstance(step, dict) for step in steps), f"{name}:review: every step must be a mapping")
    require(not any("continue-on-error" in step for step in steps), f"{name}:review: step errors must fail the check")
    require(not any(str(step.get("uses", "")).startswith("actions/checkout") for step in steps), f"{name}: PR code checkout is forbidden")

    verify, config, agent = steps
    require(set(verify) == {"name", "id", "env", "run"}, f"{name}:review: verify step differs from the trusted contract")
    require(verify["name"] == "Verify eligible pull request" and verify["id"] == "verify", f"{name}:review: verify step identity differs")
    require_exact(
        verify["env"],
        {
            "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
            "PR_NUMBER": "${{ github.event.pull_request.number || github.event.issue.number }}",
        },
        f"{name}:review: verify environment",
    )
    require(
        normalize_script(verify["run"], f"{name}:review verify run") == normalize_script(AI_VERIFY_SCRIPT, "trusted verify script"),
        f"{name}:review: same-repository verification script differs",
    )

    require(set(config) == {"name", "id", "if", "env", "run"}, f"{name}:review: configuration step differs from the trusted contract")
    require(config["name"] == "Check AI Review configuration" and config["id"] == "check_config", f"{name}:review: configuration step identity differs")
    require(normalize_expression(config["if"], f"{name}:review config if") == "steps.verify.outputs.eligible == 'true'", f"{name}:review: configuration must require verified eligibility")
    require_exact(config["env"], {"HAS_OPENAI_API_KEY": "${{ secrets.OPENAI_API_KEY != '' }}"}, f"{name}:review: configuration environment")
    require(
        normalize_script(config["run"], f"{name}:review config run") == normalize_script(AI_CONFIG_SCRIPT, "trusted configuration script"),
        f"{name}:review: configuration script differs",
    )

    require(set(agent) == {"name", "if", "uses", "env"}, f"{name}:review: PR Agent step differs from the trusted contract")
    require(agent["name"] == "Run PR Agent", f"{name}:review: PR Agent step name differs")
    require(
        normalize_expression(agent["if"], f"{name}:review agent if")
        == "steps.verify.outputs.eligible == 'true' && steps.check_config.outputs.has_openai_api_key == 'true'",
        f"{name}:review: PR Agent must require verified eligibility and configuration",
    )
    require(
        agent["uses"] == f"{PR_AGENT_REPOSITORY}@{PR_AGENT_SHA}",
        f"{name}:review: PR Agent must use {PR_AGENT_REPOSITORY}@{PR_AGENT_SHA}",
    )
    check_pinned_action(f"{name}:review", agent["uses"])
    require_exact(
        agent["env"],
        {
            "OPENAI_KEY": "${{ secrets.OPENAI_API_KEY }}",
            "OPENAI__API_BASE": "${{ vars.AI_REVIEW_BASE_URL || 'https://api.openai.com/v1' }}",
            "GITHUB_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
            "config.model": "${{ vars.AI_REVIEW_MODEL || 'gpt-6-astra' }}",
            "config.ai_timeout": "${{ vars.AI_REVIEW_MODEL_TIMEOUT_SECONDS || '900' }}",
            "config.custom_model_max_tokens": "${{ vars.AI_REVIEW_MAX_INPUT_TOKENS || '1000000' }}",
            "config.max_model_tokens": "${{ vars.AI_REVIEW_PROMPT_TOKEN_BUDGET || '100000' }}",
            "config.fallback_models": "[]",
            "config.enable_auto_approval": "false",
            "github_action_config.pr_actions": '["opened","reopened","synchronize","ready_for_review"]',
            "github_action_config.auto_review": "true",
            "github_action_config.auto_describe": "false",
            "github_action_config.auto_improve": "false",
            "pr_reviewer.persistent_comment": "true",
            "pr_reviewer.require_tests_review": "true",
            "pr_reviewer.require_security_review": "true",
        },
        f"{name}:review: PR Agent environment",
    )


def check_quality_nightly(path: Path) -> None:
    name = path.name
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    require(isinstance(data, dict), f"{name}: root must be a mapping")
    key = trigger_key(data)
    require(set(data) == {"name", key, "permissions", "concurrency", "jobs"}, f"{name}: root fields differ from the trusted contract")
    require(data["name"] == "Quality Nightly", f"{name}: name differs from the trusted contract")
    require_exact(
        data[key],
        {"schedule": [{"cron": "0 18 * * *"}], "workflow_dispatch": None},
        f"{name}: triggers",
    )
    require_exact(data.get("permissions"), {"contents": "read"}, f"{name}: permissions")
    require_exact(
        data.get("concurrency"),
        {"group": "${{ github.workflow }}-${{ github.ref }}", "cancel-in-progress": True},
        f"{name}: concurrency",
    )
    require("secrets." not in text, f"{name}: secrets are forbidden")
    jobs = data.get("jobs")
    require(isinstance(jobs, dict) and set(jobs) == {"mutation"}, f"{name}: jobs differ from the trusted contract")
    job = jobs["mutation"]
    require(isinstance(job, dict), f"{name}:mutation must be a mapping")
    require(set(job) == {"runs-on", "timeout-minutes", "steps"}, f"{name}:mutation fields differ from the trusted contract")
    require(job["runs-on"] == "ubuntu-24.04", f"{name}:mutation: ubuntu-24.04 is required")
    require(job["timeout-minutes"] == 20 and not isinstance(job["timeout-minutes"], bool), f"{name}:mutation: timeout-minutes must be 20")
    steps = job.get("steps")
    require(isinstance(steps, list) and len(steps) == 6, f"{name}:mutation: exactly six trusted steps are required")
    require(all(isinstance(step, dict) for step in steps), f"{name}:mutation: every step must be a mapping")
    require(not any("continue-on-error" in step for step in steps), f"{name}:mutation: step errors must fail the check")
    checkout, python, uv, install, run, results = steps

    require(set(checkout) == {"name", "uses", "with"}, f"{name}:mutation: checkout step differs from the trusted contract")
    require(checkout["name"] == "Checkout", f"{name}:mutation: checkout step name differs")
    require(
        isinstance(checkout.get("uses"), str) and checkout["uses"].startswith("actions/checkout@"),
        f"{name}:mutation: reviewed checkout action is required",
    )
    check_pinned_action(f"{name}:mutation", checkout["uses"])
    require_exact(step_with(f"{name}:mutation", checkout, "checkout"), {"persist-credentials": False}, f"{name}:mutation: checkout settings")

    require(set(python) == {"name", "uses", "with"}, f"{name}:mutation: Python setup step differs from the trusted contract")
    require(
        python["name"] == "Set up Python"
        and isinstance(python.get("uses"), str)
        and python["uses"].startswith("actions/setup-python@"),
        f"{name}:mutation: reviewed Python setup is required",
    )
    check_pinned_action(f"{name}:mutation", python["uses"])
    require_exact(step_with(f"{name}:mutation", python, "setup-python"), {"python-version": PYTHON, "check-latest": False}, f"{name}:mutation: Python settings")

    require(set(uv) == {"name", "uses", "with"}, f"{name}:mutation: uv setup step differs from the trusted contract")
    require(
        uv["name"] == "Set up uv"
        and isinstance(uv.get("uses"), str)
        and uv["uses"].startswith("astral-sh/setup-uv@"),
        f"{name}:mutation: reviewed uv setup is required",
    )
    check_pinned_action(f"{name}:mutation", uv["uses"])
    require_exact(step_with(f"{name}:mutation", uv, "setup-uv"), {"version": UV, "enable-cache": False}, f"{name}:mutation: uv settings")

    require(set(install) == {"name", "run"}, f"{name}:mutation: dependency install step differs")
    require(install["name"] == "Install locked dependencies", f"{name}:mutation: dependency install step name differs")
    install_command = install.get("run")
    require(
        isinstance(install_command, str) and install_command.strip() == "uv sync --project contract --frozen",
        f"{name}:mutation: locked contract dependency command differs",
    )

    require(set(run) == {"name", "env", "run"}, f"{name}:mutation: mutation step differs")
    require(run["name"] == "Run mutation tests", f"{name}:mutation: mutation step name differs")
    require_exact(run["env"], {"UV_WORKING_DIRECTORY": "contract"}, f"{name}:mutation: mutation environment")
    mutation_command = run.get("run")
    require(
        isinstance(mutation_command, str) and mutation_command.strip() == "uv run --project contract --frozen mutmut run",
        f"{name}:mutation: mutation command must run uv with the frozen contract project",
    )

    require(set(results) == {"name", "if", "env", "run"}, f"{name}:mutation: mutation results step differs")
    require(results["name"] == "Record mutation results and require an executed mutant", f"{name}:mutation: results step name differs")
    require(results["if"] == "always()", f"{name}:mutation: results must be recorded even after failure")
    require_exact(results["env"], {"UV_WORKING_DIRECTORY": "contract"}, f"{name}:mutation: results environment")
    require(
        normalize_script(results["run"], f"{name}:mutation results run")
        == normalize_script(NIGHTLY_RESULTS_SCRIPT, "trusted nightly results script"),
        f"{name}:mutation: results and executed-mutant guard differ from the trusted contract",
    )


def main() -> None:
    actual = {path.name for path in WORKFLOW_DIR.iterdir() if path.suffix in {".yml", ".yaml"}}
    expected = set(WORKFLOWS) | {AI_REVIEW_WORKFLOW, QUALITY_NIGHTLY_WORKFLOW}
    require(actual == expected, f"unvalidated workflow set: {sorted(actual)}")
    for filename, jobs in WORKFLOWS.items():
        check_workflow(WORKFLOW_DIR / filename, jobs)
    check_ai_pr_review(WORKFLOW_DIR / AI_REVIEW_WORKFLOW)
    check_quality_nightly(WORKFLOW_DIR / QUALITY_NIGHTLY_WORKFLOW)
    jobs_count = sum(map(len, WORKFLOWS.values())) + 2
    print(f"Workflow checks passed: {', '.join(sorted(actual))}; jobs={jobs_count}")


if __name__ == "__main__":
    main()
