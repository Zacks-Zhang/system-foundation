"""FS-03 public API, example and artifact-isolation assertions."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import foundation_sdk
from foundation_sdk import runtime

REPOSITORY = Path(__file__).resolve().parents[4]
EXAMPLE = REPOSITORY / "sdks" / "python" / "examples" / "fs03-policy-pep.py"

FS03_PUBLIC_SYMBOLS = {
    "Decision",
    "LocalPep",
    "PolicyMaterialConfig",
    "PolicyMaterialLimits",
    "PolicyMaterialSource",
    "PolicyRecoveryCheckpoint",
    "PolicyRefresher",
    "PolicySnapshotAuthority",
    "PolicySnapshotSource",
    "RefreshReport",
    "RuntimePolicyMaterialSource",
    "VerifiedPolicySnapshot",
}


def test_fs03_symbols_are_exported_from_runtime_and_package_root() -> None:
    assert FS03_PUBLIC_SYMBOLS <= set(foundation_sdk.__all__)
    for name in sorted(FS03_PUBLIC_SYMBOLS):
        assert hasattr(runtime, name), name
        assert getattr(runtime, name) is getattr(foundation_sdk, name), name
    assert len(runtime.__all__) == len(set(runtime.__all__))
    assert len(foundation_sdk.__all__) == len(set(foundation_sdk.__all__))
    namespace: dict[str, object] = {}
    exec("from foundation_sdk import *", namespace)  # noqa: S102
    imported = {name for name in namespace if name != "__builtins__"}
    assert imported == set(foundation_sdk.__all__)
    for name in FS03_PUBLIC_SYMBOLS:
        assert getattr(foundation_sdk, name) is getattr(runtime, name)


def test_fs03_public_exports_do_not_leak_private_or_wire_internals() -> None:
    exported = set(foundation_sdk.__all__)
    assert not {
        "_parse_envelope",
        "_build_envelope_bytes",
        "evaluate_local_pep_decision",
        "ENVELOPE_SCHEMA",
        "CHECKPOINT_SCHEMA",
        "BOOTSTRAP_RESPONSE_TYP",
    } & exported
    assert not {name for name in exported if name.startswith("_")}


def test_fs03_offline_example_runs_and_reports_uncovered_markers() -> None:
    completed = subprocess.run(
        [sys.executable, str(EXAMPLE)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0
    report = json.loads(completed.stdout)
    assert report["runtime_state_after_bootstrap"] == "READY"
    assert report["local_read_decision"]["decision"] == "ALLOW"
    assert report["local_read_decision"]["effective_category"] == "LOCAL_READ"
    assert report["fresh_sensitive_decision"]["decision"] == "DENY"
    assert report["fresh_sensitive_decision"]["reason_code"] == "fresh_facts_required"
    assert report["refresh_outcome"] == "PUBLISHED"
    assert report["refresh_attestation_advanced"] is True
    assert report["test_only_fixture"] is True
    for marker in (
        "REAL_FOUNDATION_ONLINE_ATTESTATION",
        "REAL_PLATFORM_INTEROP",
        "PRODUCTION_KMS",
        "FULL_PROVENANCE_CONTEXT",
        "FRESH_FACTS",
    ):
        assert report[marker] == "UNCOVERED"
    output = completed.stdout + completed.stderr
    assert "PRIVATE KEY" not in output
    assert "-----BEGIN" not in output
    assert not re.search(r"eyJ[A-Za-z0-9_-]{10,}", output)
    assert "Bearer " not in output
    assert '"d":' not in output


def test_fs03_runtime_modules_stay_free_of_test_fixtures_and_private_material() -> None:
    for name in ("policy_materials.py", "local_pep.py"):
        source = (REPOSITORY / "sdks" / "python" / "src" / "foundation_sdk" / "runtime" / name).read_text(
            encoding="utf-8"
        )
        assert "tests." not in source and "tests/runtime" not in source
        assert "PRIVATE KEY" not in source and "-----BEGIN" not in source
        assert "fs03_support" not in source
        assert "conformance.local_pep" not in source
