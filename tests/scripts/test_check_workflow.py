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
    Path(".github/workflows/sdk-node.yml"),
    Path(".github/workflows/core.yml"),
    Path(".github/workflows/portal.yml"),
    Path(".github/workflows/integration.yml"),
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
LINUX_SANDBOX_COMMAND = """sudo apt-get update
sudo apt-get install --yes --no-install-recommends bubblewrap=0.9.0-1build1 liburing-dev=2.5-1build1
sudo chown root:root /usr/bin/bwrap
sudo chmod 4755 /usr/bin/bwrap
test "$(stat -c '%u:%g %a' /usr/bin/bwrap)" = "0:0 4755"
if findmnt -no OPTIONS -T /usr/bin/bwrap | grep -Eq '(^|,)nosuid(,|$)'; then
  echo 'bubblewrap setuid is disabled by a nosuid mount' >&2
  exit 1
fi"""


def _linux_sandbox_step(command: str) -> str:
    body = "\n".join(f"          {line}" for line in command.splitlines())
    return (
        "      - name: Install and enable Linux OS sandbox\n"
        "        run: |\n"
        f"{body}\n"
    )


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


def test_conformance_enables_pinned_linux_sandbox_before_tests() -> None:
    workflow = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    sandbox = workflow.index(_linux_sandbox_step(LINUX_SANDBOX_COMMAND))
    assert workflow.index("run: uv sync --project conformance --frozen") < sandbox
    assert sandbox < workflow.index(
        "run: uv run --project conformance --frozen pytest conformance/tests"
    )


@pytest.mark.parametrize(
    ("case_id", "replacements"),
    [
        (
            "missing-setuid",
            (("sudo chmod 4755 /usr/bin/bwrap\n", ""),),
        ),
        (
            "missing-chown",
            (("sudo chown root:root /usr/bin/bwrap\n", ""),),
        ),
        (
            "wrong-owner",
            (
                ("sudo chown root:root /usr/bin/bwrap", "sudo chown root:users /usr/bin/bwrap"),
                ('"0:0 4755"', '"0:100 4755"'),
            ),
        ),
        (
            "wrong-mode",
            (
                ("sudo chmod 4755 /usr/bin/bwrap", "sudo chmod 0755 /usr/bin/bwrap"),
                ("= \"0:0 4755\"", "= \"0:0 0755\""),
            ),
        ),
        (
            "missing-nosuid-check",
            ((
                "if findmnt -no OPTIONS -T /usr/bin/bwrap | grep -Eq '(^|,)nosuid(,|$)'; then\n"
                "  echo 'bubblewrap setuid is disabled by a nosuid mount' >&2\n"
                "  exit 1\n"
                "fi",
                "",
            ),),
        ),
        (
            "unpinned-bubblewrap-version",
            (("bubblewrap=0.9.0-1build1", "bubblewrap"),),
        ),
        (
            "wrong-bubblewrap-version",
            (("bubblewrap=0.9.0-1build1", "bubblewrap=0.9.0-1build2"),),
        ),
        (
            "missing-bubblewrap",
            ((" bubblewrap=0.9.0-1build1", ""),),
        ),
        (
            "unpinned-liburing-dev-version",
            (("liburing-dev=2.5-1build1", "liburing-dev"),),
        ),
        (
            "wrong-liburing-dev-version",
            (("liburing-dev=2.5-1build1", "liburing-dev=2.5-1build2"),),
        ),
        (
            "missing-liburing-dev",
            ((" liburing-dev=2.5-1build1", ""),),
        ),
    ],
)
def test_incomplete_or_mutated_linux_sandbox_setup_is_rejected(
    repo_root: Path,
    case_id: str,
    replacements: tuple[tuple[str, str], ...],
) -> None:
    workflow = repo_root / ".github/workflows/ci.yml"
    text = workflow.read_text(encoding="utf-8")
    original = _linux_sandbox_step(LINUX_SANDBOX_COMMAND)
    mutated_command = LINUX_SANDBOX_COMMAND
    for old, new in replacements:
        assert old in mutated_command, (case_id, old)
        mutated_command = mutated_command.replace(old, new, 1)
    assert mutated_command != LINUX_SANDBOX_COMMAND
    assert text.count(original) == 1
    workflow.write_text(
        text.replace(original, _linux_sandbox_step(mutated_command)),
        encoding="utf-8",
    )

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "ci.yml:conformance" in output
    assert "commands differ from the required local validation" in output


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


def test_sdk_node_workflow_commands_are_enforced(repo_root: Path) -> None:
    workflow = repo_root / ".github/workflows/sdk-node.yml"
    text = workflow.read_text(encoding="utf-8")
    old = "run: npm run typecheck --prefix sdks/node"
    assert old in text
    workflow.write_text(text.replace(old, "run: npm run typecheck --prefix sdks/typescript", 1), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "sdk-node.yml:sdk-node" in output
    assert "commands differ from the required local validation" in output


def test_missing_sdk_node_workflow_is_rejected(repo_root: Path) -> None:
    (repo_root / ".github/workflows/sdk-node.yml").unlink()
    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unvalidated workflow set" in output


def test_core_workflow_commands_are_enforced(repo_root: Path) -> None:
    workflow = repo_root / ".github/workflows/core.yml"
    text = workflow.read_text(encoding="utf-8")
    old = "run: bash core/scripts/ci.sh --skip-sync"
    assert old in text
    workflow.write_text(text.replace(old, "run: bash core/scripts/ci.sh", 1), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "core.yml:core" in output
    assert "commands differ from the required local validation" in output


def test_missing_core_workflow_is_rejected(repo_root: Path) -> None:
    (repo_root / ".github/workflows/core.yml").unlink()
    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unvalidated workflow set" in output


def test_portal_workflow_commands_are_enforced(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "portal.yml"
    text = workflow.read_text(encoding="utf-8")
    old = "run: npm run typecheck --prefix portal/bff"
    assert old in text
    workflow.write_text(text.replace(old, "run: npm run typecheck --prefix sdks/node", 1), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "portal.yml:portal" in output
    assert "commands differ from the required local validation" in output


def test_missing_portal_workflow_is_rejected(repo_root: Path) -> None:
    (repo_root / ".github/workflows/portal.yml").unlink()
    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unvalidated workflow set" in output


def test_integration_workflow_commands_are_enforced(repo_root: Path) -> None:
    workflow = repo_root / ".github/workflows/integration.yml"
    text = workflow.read_text(encoding="utf-8")
    old = "run: bash integration/scripts/ci.sh --skip-sync"
    assert old in text
    workflow.write_text(text.replace(old, "run: bash integration/scripts/ci.sh", 1), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "integration.yml:integration" in output
    assert "commands differ from the required local validation" in output


def test_missing_integration_workflow_is_rejected(repo_root: Path) -> None:
    (repo_root / ".github/workflows/integration.yml").unlink()
    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "unvalidated workflow set" in output
