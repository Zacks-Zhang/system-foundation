from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = Path("scripts/check_workflow.py")
WORKFLOWS = (
    Path(".github/workflows/ci.yml"),
    Path(".github/workflows/docs.yml"),
    Path(".github/workflows/ai-pr-review.yml"),
    Path(".github/workflows/quality-nightly.yml"),
)
# The Node.js 20 pins behind HOST-GITHUB-2 finding R3-P3-001; the validator must keep rejecting them.
NODE20_PINS = {
    "actions/checkout": "11bd71901bbe5b1630ceea73d27597364c9af683",
    "actions/setup-python": "a26af69be951a213d495a4c3e4e4022e16d87065",
    "actions/setup-node": "49933ea5288caeca8642d1e84afbd3f7d6820020",
    "astral-sh/setup-uv": "b75a909f75acd358c2196fb9a5f1299a9a8868a4",
}
# repository -> (pinned commit, upstream release tag). Each pinned action.yml declares `runs.using: node24`.
NODE24_PINS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
    "actions/setup-python": ("6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", "v7.1.0"),
    "actions/setup-node": ("8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce", "v7.2.0"),
    "astral-sh/setup-uv": ("36300bab3f61b84e19f32b6bd26b7897f3c7e951", "v10.4.2"),
}
PR_AGENT_SHA = "e673a02076ce09a4726c3d0c3cc85780e59ca52b"
CHECKOUT_SHA = NODE24_PINS["actions/checkout"][0]


@pytest.fixture
def repo_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / VALIDATOR, root / VALIDATOR)
    for workflow in WORKFLOWS:
        shutil.copy2(REPO_ROOT / workflow, root / workflow)
    return root


def run_validator(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(root / VALIDATOR)],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )


def test_unmodified_layout_passes(repo_root: Path) -> None:
    result = run_validator(repo_root)
    assert result.returncode == 0, result.stderr
    assert "Workflow checks passed" in result.stdout


def test_boolean_timeout_is_rejected(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8")
    start = text.index("  typescript:\n")
    end = text.index("  conformance:", start)
    block, count = re.subn(r"timeout-minutes: \d+", "timeout-minutes: true", text[start:end], count=1)
    assert count == 1
    workflow.write_text(text[:start] + block + text[end:], encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "ci.yml:typescript" in output
    assert "True" in output
    assert "timeout-minutes must be an integer" in output


def test_checkout_with_null_is_rejected(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8")
    block = "        with:\n          persist-credentials: false\n"
    assert text.count(block) == 4
    workflow.write_text(text.replace(block, "        with:\n", 1), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "ci.yml:contract" in output
    assert "checkout with must be a mapping: None" in output


@pytest.mark.parametrize("repository", sorted(NODE24_PINS))
def test_action_pins_match_node24_releases(repo_root: Path, repository: str) -> None:
    sha, version = NODE24_PINS[repository]
    expected = f"uses: {repository}@{sha} # {version}"
    pins = []
    for workflow in WORKFLOWS:
        text = (repo_root / workflow).read_text(encoding="utf-8")
        pins += re.findall(rf"uses: {re.escape(repository)}@[0-9a-f]{{40}}.*", text)
    assert pins, f"{repository} is not pinned"
    assert set(pins) == {expected}, pins


@pytest.mark.parametrize("repository", sorted(NODE20_PINS))
def test_node20_action_pin_is_rejected(repo_root: Path, repository: str) -> None:
    sha, _ = NODE24_PINS[repository]
    workflow = repo_root / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8")
    workflow.write_text(text.replace(f"{repository}@{sha}", f"{repository}@{NODE20_PINS[repository]}"), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert f"unverified action pin: {repository}@{NODE20_PINS[repository]}" in output


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def test_unvalidated_workflow_with_privileged_trigger_and_secret_is_rejected(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "rogue.yml"
    workflow.write_text(
        """name: Rogue
on:
  pull_request_target:
permissions:
  contents: write
jobs:
  probe:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ secrets.UNTRUSTED_VALUE }}"
""",
        encoding="utf-8",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unvalidated workflow set" in output


def test_legacy_workflows_still_reject_pull_request_target(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "docs.yml"
    replace_once(workflow, "on:\n  push:", "on:\n  pull_request_target:\n  push:")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "docs.yml: pull_request_target is forbidden" in output


def test_legacy_workflows_still_reject_secrets(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "docs.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8") + "\nenv:\n  UNREVIEWED: ${{ secrets.UNREVIEWED_VALUE }}\n",
        encoding="utf-8",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "docs.yml: secrets are forbidden" in output


def test_legacy_workflow_commands_remain_exact(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "docs.yml"
    replace_once(workflow, "run: python3 scripts/check_docs.py", "run: python3 scripts/check_docs.py --skip")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "commands differ from the required local validation" in output


def test_untrusted_similar_filename_is_not_allowlisted(repo_root: Path) -> None:
    source = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    shutil.copy2(source, source.with_name("ai-pr-review-copy.yml"))

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unvalidated workflow set" in output


def test_ai_review_requires_reviewed_pr_agent_commit(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(workflow, PR_AGENT_SHA, "0" * 40)

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert f"PR Agent must use the-pr-agent/pr-agent@{PR_AGENT_SHA}" in output


def test_ai_review_rejects_excessive_permissions(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(
        workflow,
        "permissions:\n  contents: read\n  issues: write\n  pull-requests: write\n",
        "permissions:\n  contents: read\n  issues: write\n  pull-requests: write\n  actions: write\n",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "ai-pr-review.yml: permissions differs from the trusted contract" in output


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("github.event.sender.type != 'Bot' &&", "true &&"),
        ("github.event.pull_request.draft == false &&", "true &&"),
        ("github.event.pull_request.head.repo.full_name == github.repository", "true"),
        ("github.event.comment.author_association == 'OWNER' ||", "true ||"),
        ("github.event.comment.author_association == 'MEMBER' ||", "true ||"),
        ("github.event.comment.author_association == 'COLLABORATOR'", "true"),
    ],
)
def test_ai_review_requires_all_trusted_trigger_guards(repo_root: Path, old: str, new: str) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(workflow, old, new)

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "eligibility condition differs" in output


def test_ai_review_comment_trigger_requires_live_same_repository_check(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(workflow, 'if [ "$pr_repo" != "$GITHUB_REPOSITORY" ]; then', "if false; then")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "same-repository verification script differs" in output


def test_ai_review_rejects_pull_request_code_checkout(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(
        workflow,
        f"uses: the-pr-agent/pr-agent@{PR_AGENT_SHA} # v0.50.0",
        f"uses: actions/checkout@{CHECKOUT_SHA} # v7.0.1",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "PR code checkout is forbidden" in output


def test_ai_review_rejects_unlisted_secret_name(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(workflow, "secrets.OPENAI_API_KEY", "secrets.UNREVIEWED_TOKEN")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "forbidden Secret reference" in output


def test_ai_review_allows_only_trusted_secret_positions(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ai-pr-review.yml"
    replace_once(
        workflow,
        "        env:\n          HAS_OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY != '' }}\n",
        "        env:\n          HAS_OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY != '' }}\n          EXTRA_COPY: ${{ secrets.OPENAI_API_KEY }}\n",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "configuration environment differs from the trusted contract" in output


def test_nightly_rejects_mutation_noop(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "quality-nightly.yml"
    replace_once(workflow, "run: uv run --project contract --frozen mutmut run", "run: true")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "mutation command must run uv with the frozen contract project" in output


def test_nightly_requires_executed_mutant_guard(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "quality-nightly.yml"
    replace_once(
        workflow,
        "          if ! printf '%s\\n' \"$results\" | grep -Eq ': (killed|survived|timeout|suspicious)$'; then",
        "          if false; then",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "results and executed-mutant guard differ" in output


def test_nightly_rejects_excessive_permissions(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "quality-nightly.yml"
    replace_once(workflow, "permissions:\n  contents: read\n", "permissions:\n  contents: read\n  actions: write\n")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "quality-nightly.yml: permissions differs from the trusted contract" in output


def test_nightly_rejects_unreviewed_action_pin(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "quality-nightly.yml"
    replace_once(workflow, f"actions/checkout@{CHECKOUT_SHA}", f"actions/checkout@{NODE20_PINS['actions/checkout']}")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unverified action pin" in output


def test_nightly_requires_nonpersistent_checkout_credentials(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "quality-nightly.yml"
    replace_once(workflow, "persist-credentials: false", "persist-credentials: true")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "checkout settings differs from the trusted contract" in output
