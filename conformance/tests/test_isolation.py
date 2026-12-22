from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import zipfile

import pytest

from common import prepare_artifacts, sha256
from isolation import (
    NODE_EXPORTS,
    PYTHON_EXPORTS,
    _consumer_domain_findings,
    _policy_clock_control_findings,
    _policy_oracle_plan,
    _policy_stage_findings,
    _snapshot_consumer_findings,
    inspect_artifacts,
    inspect_sources,
)


REPOSITORY = Path(__file__).resolve().parents[2]
PRIVATE_D = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"


def source_snapshot() -> str:
    paths = [REPOSITORY / "contract/generated", REPOSITORY / "sdks/python/src", REPOSITORY / "sdks/python/pyproject.toml", REPOSITORY / "sdks/typescript/src", REPOSITORY / "sdks/typescript/scripts", REPOSITORY / "sdks/typescript/package.json", REPOSITORY / "sdks/typescript/package-lock.json"]
    digest = hashlib.sha256()
    for root in paths:
        files = sorted(
            p for p in root.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix not in {".pyc", ".pyo"}
        ) if root.is_dir() else [root]
        for path in files:
            digest.update(path.relative_to(REPOSITORY).as_posix().encode() + b"\0" + sha256(path).encode() + b"\n")
    return digest.hexdigest()


def artifacts():
    before = source_snapshot()
    values = prepare_artifacts(REPOSITORY)
    original_hashes = {name: sha256(Path(values[name])) for name in ("python_wheel", "python_sdist", "typescript_tarball")}
    yield values
    assert source_snapshot() == before
    assert {name: sha256(Path(values[name])) for name in original_hashes} == original_hashes
    if values["build"]["mode"] == "rebuilt":
        shutil.rmtree(values["build"]["directory"])


artifacts = pytest.fixture(scope="session")(artifacts)


def inject(path: Path, destination: Path, name: str, content: bytes) -> Path:
    shutil.copy2(path, destination)
    if destination.suffix == ".whl":
        with zipfile.ZipFile(destination, "a") as archive:
            archive.writestr(name, content)
    else:
        replacement = destination.with_suffix(destination.suffix + ".new")
        with tarfile.open(destination, "r:gz") as source, tarfile.open(replacement, "w:gz") as target:
            for member in source.getmembers():
                target.addfile(member, source.extractfile(member) if member.isfile() else None)
            info = tarfile.TarInfo(name)
            info.size = len(content)
            target.addfile(info, io.BytesIO(content))
        replacement.replace(destination)
    return destination


def replace_entry(path: Path, destination: Path, suffix: str, old: bytes, new: bytes) -> Path:
    replacements = 0
    replacement = destination.with_suffix(destination.suffix + ".new")
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as source, zipfile.ZipFile(replacement, "w") as target:
            for info in source.infolist():
                content = source.read(info)
                if info.filename.endswith(suffix):
                    assert old in content
                    content = content.replace(old, new)
                    replacements += 1
                target.writestr(info, content)
    else:
        with tarfile.open(path, "r:gz") as source, tarfile.open(replacement, "w:gz") as target:
            for member in source.getmembers():
                content = source.extractfile(member).read() if member.isfile() else None
                if member.name.endswith(suffix):
                    assert content is not None and old in content
                    content = content.replace(old, new)
                    member.size = len(content)
                    replacements += 1
                target.addfile(member, io.BytesIO(content) if content is not None else None)
    assert replacements == 1
    replacement.replace(destination)
    return destination


def run_injection(artifacts, artifact: str, mutated: Path, tmp_path: Path, rule: str) -> None:
    original = Path(artifacts[artifact])
    before = sha256(original)
    values = deepcopy(artifacts)
    values[artifact] = str(mutated)
    report_path = tmp_path / "isolation.json"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.update({
        "FC04A_PYTHON_WHEEL": str(values["python_wheel"]),
        "FC04A_PYTHON_SDIST": str(values["python_sdist"]),
        "FC04A_TS_TARBALL": str(values["typescript_tarball"]),
    })
    completed = subprocess.run(["bash", str(REPOSITORY / "conformance/check-isolation.sh"), "--output", str(report_path)], cwd=REPOSITORY, env=env, text=True, capture_output=True)
    assert completed.returncode == 1, completed.stderr
    report = json.loads(report_path.read_text())
    assert report["status"] == "FAIL"
    assert report["kit"] == {"name": "FC/FS-00-L0", "level": "FC-FS-00/OP306 L0"}
    assert report["install_verification"] == []
    assert rule in {finding["rule"] for finding in report["findings"]}
    assert sha256(original) == before
    assert sha256(mutated) != before


def test_actual_production_sources_include_and_isolate_jws():
    result = inspect_sources()
    assert result["findings"] == []
    assert "sdks/python/src/foundation_sdk/manifest.py" in result["inventory"]["files"]
    assert "sdks/typescript/src/manifest.ts" in result["inventory"]["files"]
    assert "sdks/python/src/foundation_sdk/workload_jws.py" in result["inventory"]["files"]
    assert "sdks/typescript/src/jws.ts" in result["inventory"]["files"]
    assert "sdks/python/src/foundation_sdk/identity_context.py" in result["inventory"]["files"]
    assert "sdks/python/src/foundation_sdk/context_envelope.py" in result["inventory"]["files"]
    assert "sdks/python/src/foundation_sdk/snapshot.py" in result["inventory"]["files"]
    assert "sdks/typescript/src/identity-context.ts" in result["inventory"]["files"]
    assert "sdks/typescript/src/context-envelope.ts" in result["inventory"]["files"]
    assert "sdks/typescript/src/snapshot.ts" in result["inventory"]["files"]
    assert "sdks/python/src/foundation_sdk/_generated/schemas/context-envelope.json" in result["inventory"]["files"]
    assert "sdks/typescript/src/_generated/index.ts" in result["inventory"]["files"]
    assert not any(
        "__pycache__" in name or Path(name).suffix in {".pyc", ".pyo"}
        for name in result["inventory"]["files"]
    )
    assert result["inventory"]["nonproduction_exclusions"] == [
        "sdks/python/src/foundation_sdk/conformance_probe.py",
        "sdks/typescript/src/conformance.ts",
        "sdks/typescript/src/test-only-policy-fault.ts",
        "sdks/typescript/src/test-only-trust.ts",
    ]


def test_actual_archives_dependencies_exports_and_jws_are_isolated(artifacts):
    result = inspect_artifacts(artifacts)
    assert result["findings"] == []
    for artifact in ("python_wheel", "python_sdist"):
        inventory = result["inventory"][artifact]
        assert "cryptography==46.0.3" in inventory["dependencies"]
        assert set(inventory["exports"]) == PYTHON_EXPORTS
        assert any(name.endswith("foundation_sdk/manifest.py") for name in inventory["entries"])
        assert any(name.endswith("foundation_sdk/workload_jws.py") for name in inventory["entries"])
        assert any(name.endswith("foundation_sdk/identity_context.py") for name in inventory["entries"])
        assert any(name.endswith("foundation_sdk/context_envelope.py") for name in inventory["entries"])
        assert any(name.endswith("foundation_sdk/snapshot.py") for name in inventory["entries"])
        for name in (
            "action-invocation.json", "async-context-record.json", "authorization-scope.json",
            "context-envelope.json", "http-body.json", "nonce-record.json", "replay-record.json",
            "request-binding.json", "resource-facts.json", "semantic-headers.json",
        ):
            assert any(path.endswith(f"_generated/schemas/{name}") for path in inventory["entries"])
    node = result["inventory"]["typescript_tarball"]
    assert node["dependencies"]["@noble/curves"] == "2.0.1"
    assert set(node["exports"]) == NODE_EXPORTS
    assert "package/dist/manifest.js" in node["entries"]
    assert "package/dist/manifest.d.ts" in node["entries"]
    assert "package/dist/jws.js" in node["entries"]
    assert "package/dist/jws.d.ts" in node["entries"]
    assert "package/dist/identity-context.js" in node["entries"]
    assert "package/dist/identity-context.d.ts" in node["entries"]
    assert "package/dist/context-envelope.js" in node["entries"]
    assert "package/dist/context-envelope.d.ts" in node["entries"]
    assert "package/dist/snapshot.js" in node["entries"]
    assert "package/dist/snapshot.d.ts" in node["entries"]
    assert not any("conformance" in name or "test-only" in name for name in node["entries"])


def test_renamed_decommented_runtime_fault_is_still_isolated(artifacts, tmp_path):
    original = Path(artifacts["typescript_tarball"])
    compiled = Path(artifacts["typescript_probe"]).with_name("test-only-policy-fault.js").read_text(encoding="utf-8")
    stripped = re.sub(r"/\*.*?\*/", "", compiled, flags=re.S).encode("utf-8")
    assert not re.search(rb"test[-_ ]only", stripped, re.I)
    assert b"injected policy runtime fault" in stripped
    mutated = inject(
        original,
        tmp_path / original.name,
        "package/dist/policy-fault-helper.js",
        stripped,
    )
    run_injection(artifacts, "typescript_tarball", mutated, tmp_path, "test_only_runtime_fault")


def test_manifest_consumer_inventory_is_exact(artifacts):
    report = inspect_artifacts(artifacts)
    assert report["findings"] == []
    for artifact in ("python_wheel", "python_sdist", "typescript_tarball"):
        assert artifact in report["inventory"]
    document = json.loads((REPOSITORY / "contract/generated/vectors/manifest.json").read_text())
    accepted = sum(vector["expected"]["accepted"] for vector in document["vectors"])
    assert (len(document["vectors"]), accepted, len(document["vectors"]) - accepted) == (103, 27, 76)


def test_identity_and_context_three_artifact_execution_are_exact(artifacts):
    from isolation import verify_installations
    from policy.oracle.runner import stage_oracle_cases

    document = json.loads((REPOSITORY / "contract/generated/vectors/identity-context.json").read_text())
    accepted = sum(vector["expected"]["accepted"] for vector in document["vectors"])
    assert (len(document["vectors"]), accepted, len(document["vectors"]) - accepted) == (64, 14, 50)
    context_document = json.loads((REPOSITORY / "contract/generated/vectors/context-envelope.json").read_text())
    context_accepted = sum(vector["expected"]["accepted"] for vector in context_document["vectors"])
    assert (len(context_document["vectors"]), context_accepted, len(context_document["vectors"]) - context_accepted) == (58, 16, 42)
    snapshot_document = json.loads((REPOSITORY / "contract/generated/vectors/snapshot.json").read_text())
    snapshot_accepted = sum(vector["expected"]["accepted"] for vector in snapshot_document["vectors"])
    assert (len(snapshot_document["vectors"]), snapshot_accepted, len(snapshot_document["vectors"]) - snapshot_accepted) == (98, 24, 74)
    installations = verify_installations(artifacts)
    assert len(installations) == 3
    stage_cases = stage_oracle_cases("S05-06")
    control_cases = [item for item in stage_cases if item["oracle_controls"]]
    public_cases = [item for item in stage_cases if not item["oracle_controls"]]
    assert len(public_cases) == 296
    for installation in installations:
        assert set(installation["consumer"]) == {
            "status", "signature_golden", "digest", "workload_jws",
            "registration_facts", "manifest", "identity_context", "context_envelope",
            "snapshot", "compatibility", "jcs", "workload_registration",
            "problem", "fence_approval", "http_events",
        }
        identity = installation["consumer"]["identity_context"]
        assert identity == {"vectors": 64, "accepted": 14, "rejected": 50}
        context = installation["consumer"]["context_envelope"]
        assert context == {"vectors": 58, "accepted": 16, "rejected": 42}
        snapshot = installation["consumer"]["snapshot"]
        assert snapshot == {"vectors": 98, "accepted": 24, "rejected": 74, "mismatches": 0}
        assert _snapshot_consumer_findings(installation["artifact"], snapshot_document, snapshot) == []
        oracle = installation["policy_oracle"]
        # Every published archive executes the current stage's public-request
        # oracle cases; the harness-injected control cases stay excluded and
        # are reported instead of being compared against a public artifact.
        assert oracle["stage"] == "S05-06"
        assert oracle["stage_case_count"] == len(stage_cases)
        assert oracle["excluded_control_case_count"] == len(control_cases)
        assert oracle["case_count"] == 296
        assert oracle["finding_count"] == 0, oracle["findings"]
        assert oracle["findings"] == []
        assert oracle["accepted"] + oracle["rejected"] == oracle["case_count"]
        assert oracle["accepted"] == sum(
            item["case"]["expected"]["accepted"] for item in public_cases
        )
        assert set(oracle["operations"]) == {
            item["case"]["operation"] for item in stage_cases
        }
        assert {entry["case_id"] for entry in oracle["excluded_control_cases"]} == {
            item["case"]["case_id"] for item in control_cases
        }
        clock = oracle["clock_control"]
        assert clock["mode"] == "frozen_monotonic_zero"
        assert clock["frozen_value_ms"] == 0
        assert clock["repeat_count"] == 2
        assert clock["deterministic_slice"] is True
        assert len(set(clock["result_sha256"])) == 1
        assert clock["control_case_id"] == "case.rel-bundle-provenance-context"
        assert clock["control_frozen"]["accepted"] is True
        assert clock["control_frozen"]["error_code"] is None
        assert clock["control_advancing_clock_ms"] == 1000
        assert clock["control_advancing"]["accepted"] is False
        assert clock["control_advancing"]["error_code"] == "invalid_request"


def test_all_twelve_runnable_domains_are_executed_by_each_artifact(artifacts):
    from isolation import CONSUMER_VECTOR_DOMAINS, verify_installations

    installations = verify_installations(artifacts)
    assert len(installations) == 3
    for installation in installations:
        for domain, filename in CONSUMER_VECTOR_DOMAINS:
            document = json.loads(
                (REPOSITORY / "contract/generated/vectors" / filename).read_text(encoding="utf-8")
            )
            accepted = sum(vector["expected"]["accepted"] for vector in document["vectors"])
            expected = {
                "vectors": len(document["vectors"]),
                "accepted": accepted,
                "rejected": len(document["vectors"]) - accepted,
            }
            if domain == "snapshot":
                expected["mismatches"] = 0
            summary = installation["consumer"][domain]
            assert {field: summary[field] for field in expected} == expected
            assert _consumer_domain_findings(
                installation["artifact"], domain, document, summary
            ) == []


def test_consumer_domain_findings_reject_missing_or_tampered_results():
    document = json.loads(
        (REPOSITORY / "contract/generated/vectors/http-events.json").read_text(encoding="utf-8")
    )
    valid = {"vectors": 80, "accepted": 26, "rejected": 54}
    assert _consumer_domain_findings("python_wheel", "http_events", document, valid) == []
    for tampered in (
        {"vectors": 79, "accepted": 26, "rejected": 53},
        {"vectors": 80, "accepted": 25, "rejected": 55},
        None,
    ):
        findings = _consumer_domain_findings(
            "python_wheel", "http_events", document, tampered
        )
        assert findings
        assert {finding["rule"] for finding in findings} == {
            "http_events_consumer_mismatch"
        }


def test_artifact_policy_oracle_rejects_a_tampered_published_result():
    from isolation import _policy_oracle_findings, _policy_oracle_plan

    plan = _policy_oracle_plan("S05-06")
    assert plan["stage_case_count"] > len(plan["cases"])
    accepted = next(
        item for item in plan["cases"] if item["case"]["expected"]["accepted"]
    )
    expected = accepted["case"]["expected"]
    tampered = {
        "operation": accepted["case"]["operation"],
        "accepted": True,
        "error_code": None,
        "canonical_hex": "00",
        "digest": expected["digest"],
        "proof_kind": expected["proof_kind"],
        "provenance_proof": expected["provenance_proof"],
        "decision": expected["decision"],
        "matched_rule_ids": expected["matched_rule_ids"],
        "suppressed_effects": [],
    }
    findings = _policy_oracle_findings("python_wheel", [accepted], [tampered])
    assert len(findings) == 1
    assert findings[0]["rule"] == "policy_oracle_mismatch"
    assert findings[0]["path"] == accepted["case"]["case_id"]
    assert findings[0]["artifact"] == "python_wheel"
    assert findings[0]["case_id"] == accepted["case"]["case_id"]
    assert findings[0]["expected"] == expected
    assert findings[0]["actual"]["accepted"] is True
    assert findings[0]["actual"]["canonical_sha256"] == hashlib.sha256(b"\x00").hexdigest()
    assert findings[0]["actual"] != expected
    missing = _policy_oracle_findings("python_wheel", [accepted], [])
    assert missing[0]["rule"] == "policy_oracle_result_count"


def test_policy_clock_control_requires_frozen_acceptance_and_advancing_rejection():
    plan = _policy_oracle_plan("S05-06")
    accepted = {"accepted": True, "error_code": None, "digest": plan["control_expected"]["digest"]}
    rejected = {"accepted": False, "error_code": "invalid_request", "digest": None}
    assert _policy_clock_control_findings("python_wheel", plan, accepted, rejected) == []

    findings = _policy_clock_control_findings("python_wheel", plan, rejected, accepted)
    assert {finding["rule"] for finding in findings} == {
        "policy_clock_frozen_control_failed",
        "policy_clock_advancing_control_failed",
    }
    for finding in findings:
        assert {"artifact", "case_id", "expected", "actual"} <= finding.keys()
        assert finding["artifact"] == "python_wheel"
        assert finding["case_id"] == "case.rel-bundle-provenance-context"


def test_policy_stage_and_control_inventory_drift_fail():
    plan = _policy_oracle_plan("S05-06")
    valid = {
        "stage": "S05-06",
        "stage_case_count": 314,
        "case_count": 296,
        "excluded_control_case_count": 18,
        "clock_control": {
            "deterministic_slice": True,
            "repeat_count": 2,
            "result_sha256": ["sha256:" + "1" * 64, "sha256:" + "1" * 64],
        },
    }
    assert plan["stage"] == "S05-06"
    assert plan["stage_case_count"] == 314
    assert len(plan["excluded"]) == 18
    assert _policy_stage_findings("python_wheel", valid) == []
    for mutation in (
        {"stage": "S05-05"},
        {"stage_case_count": 313},
        {"excluded_control_case_count": 19},
        {"clock_control": {**valid["clock_control"], "deterministic_slice": False}},
    ):
        findings = _policy_stage_findings("python_wheel", {**valid, **mutation})
        assert findings
        assert {finding["rule"] for finding in findings} <= {
            "policy_stage_drift", "policy_control_drift"
        }


def test_snapshot_consumer_findings_reject_incomplete_or_mismatched_results():
    document = json.loads((REPOSITORY / "contract/generated/vectors/snapshot.json").read_text())
    valid = {"vectors": 98, "accepted": 24, "rejected": 74, "mismatches": 0}
    assert _snapshot_consumer_findings("python_wheel", document, valid) == []
    for tampered in (
        {"vectors": 97, "accepted": 24, "rejected": 73, "mismatches": 0},
        {"vectors": 98, "accepted": 23, "rejected": 75, "mismatches": 0},
        {"vectors": 98, "accepted": 24, "rejected": 74, "mismatches": 1},
        None,
    ):
        findings = _snapshot_consumer_findings("python_wheel", document, tampered)
        assert findings
        assert {finding["rule"] for finding in findings} == {"snapshot_consumer_mismatch"}


def test_tampered_snapshot_consumer_result_fails_isolation_gate(artifacts, tmp_path):
    original = Path(artifacts["python_wheel"])
    mutated = replace_entry(
        original,
        tmp_path / original.name,
        "foundation_sdk/snapshot.py",
        b"    return material\n",
        b"    return SnapshotMaterial(None, None, None)\n",
    )
    before = sha256(original)
    report_path = tmp_path / "isolation.json"
    env = dict(
        os.environ,
        PYTHONDONTWRITEBYTECODE="1",
        FC04A_PYTHON_WHEEL=str(mutated),
        FC04A_PYTHON_SDIST=str(artifacts["python_sdist"]),
        FC04A_TS_TARBALL=str(artifacts["typescript_tarball"]),
    )
    completed = subprocess.run(
        ["bash", str(REPOSITORY / "conformance/check-isolation.sh"), "--output", str(report_path)],
        cwd=REPOSITORY,
        env=env,
        text=True,
        capture_output=True,
    )
    assert completed.returncode == 1, completed.stderr
    report = json.loads(report_path.read_text())
    assert report["status"] == "FAIL"
    assert "snapshot_consumer_mismatch" in {finding["rule"] for finding in report["findings"]}
    assert len(report["install_verification"]) == 3
    assert report["install_verification"][0]["consumer"]["snapshot"]["mismatches"] > 0
    assert sha256(original) == before
    assert sha256(mutated) != before


def test_tampered_non_golden_jws_rejection_fails_isolation_gate(artifacts, tmp_path):
    original = Path(artifacts["python_wheel"])
    mutated = replace_entry(
        original,
        tmp_path / original.name,
        "foundation_sdk/workload_jws.py",
        b"    except InvalidSignature as error:\n"
        b"        raise ContractError(\"integrity_error\", \"Ed25519 Compact JWS signature mismatch\") from error\n",
        b"    except InvalidSignature:\n        return\n",
    )
    before = sha256(original)
    report_path = tmp_path / "isolation.json"
    env = dict(
        os.environ,
        PYTHONDONTWRITEBYTECODE="1",
        FC04A_PYTHON_WHEEL=str(mutated),
        FC04A_PYTHON_SDIST=str(artifacts["python_sdist"]),
        FC04A_TS_TARBALL=str(artifacts["typescript_tarball"]),
    )
    completed = subprocess.run(
        ["bash", str(REPOSITORY / "conformance/check-isolation.sh"), "--output", str(report_path)],
        cwd=REPOSITORY,
        env=env,
        text=True,
        capture_output=True,
    )
    assert completed.returncode == 1, completed.stderr
    assert "workload.jws.reject.trust.wrong-public-key" in completed.stderr
    assert sha256(original) == before
    assert sha256(mutated) != before


def test_forbidden_production_samples_fail_without_mutating_original(artifacts, tmp_path, artifact, entry, content, rule):
    original = Path(artifacts[artifact])
    mutated = inject(original, tmp_path / original.name, entry, content)
    run_injection(artifacts, artifact, mutated, tmp_path, rule)


test_forbidden_production_samples_fail_without_mutating_original = pytest.mark.parametrize(
    "artifact,entry,content,rule",
    [
        ("python_wheel", "foundation_sdk/root.pem", b"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n", "private_key"),
        ("python_wheel", "foundation_sdk/embedded_jwk.py", ('PRIVATE_JWK = {"kty":"OKP","crv":"Ed25519","d":"' + PRIVATE_D + '"}\n').encode(), "private_jwk"),
        ("python_sdist", "foundation_sdk-0.1.0/src/foundation_sdk/config.py", b"test_only_private_jwk = 'external'\n", "test_only_material"),
        ("python_wheel", "foundation_sdk/trust.py", b"test_only_trust = {}\n", "test_only_material"),
        ("typescript_tarball", "package/dist/trust.js", b'export const root = "foundation-registration-test-root";\n', "test_only_key_material"),
        ("typescript_tarball", "package/dist/test-only-trust.js", b"export {};\n", "test_only_material"),
        ("typescript_tarball", "package/dist/test-only-policy-fault.js", b"export {};\n", "test_only_material"),
        ("typescript_tarball", "package/dist/runtime.js", b'import "../../conformance/run-l0.js";\n', "conformance_import"),
        ("python_sdist", "foundation_sdk-0.1.0/src/foundation_sdk/fake.py", b"class FakeFoundation: pass\n", "fake_foundation"),
        ("python_wheel", "foundation_sdk/policy.py", b"class AllowAllPEP: pass\n", "allow_all_pep"),
        ("typescript_tarball", "package/dist/tenant.js", b"export class FixedTenantProvider {}\n", "fixed_tenant_provider"),
        ("python_sdist", "foundation_sdk-0.1.0/src/foundation_sdk/config.py", b"disable_signature_verification = True\n", "signature_verification_switch"),
        ("typescript_tarball", "package/dist/jws-options.js", b'export const header = "{\\"jku\\":\\"https://keys.invalid/root.jwks\\"}";\n', "remote_key_fetch"),
        ("python_wheel", "foundation_sdk/jws_options.py", b'header = {"x5u": "https://keys.invalid/root.pem"}\n', "remote_key_fetch"),
        ("typescript_tarball", "package/dist/remote.js", b'import { get } from "node:https";\n', "remote_key_fetch"),
        ("python_wheel", "foundation_sdk/remote.py", b"from urllib.request import urlopen\n", "remote_key_fetch"),
        ("python_wheel", "foundation_sdk/generator/generate.py", b"# generator\n", "contract_generator"),
        ("typescript_tarball", "package/test/runner.js", b"export {};\n", "tests_or_fixtures"),
        ("python_sdist", "foundation_sdk-0.1.0/src/foundation_sdk/fixtures/vector.json", b"{}\n", "tests_or_fixtures"),
        ("typescript_tarball", "package/dist/workload-registration-jws.json", b"{}\n", "test_vectors"),
    ],
)(test_forbidden_production_samples_fail_without_mutating_original)


@pytest.mark.parametrize(
    "artifact,suffix,old,new",
    [
        ("python_wheel", "foundation_sdk/workload_jws.py", b"public_key.verify(", b"public_key.not_called("),
        ("python_wheel", "foundation_sdk/identity_context.py", b"_public_key(public_jwk).verify(", b"_public_key(public_jwk).not_called("),
        ("python_wheel", "foundation_sdk/context_envelope.py", b"_public_key(public_key_jwk).verify(", b"_public_key(public_key_jwk).not_called("),
        ("python_sdist", "src/foundation_sdk/workload_jws.py", b"public_key.verify(", b"public_key.not_called("),
        ("python_sdist", "src/foundation_sdk/identity_context.py", b"_public_key(public_jwk).verify(", b"_public_key(public_jwk).not_called("),
        ("python_sdist", "src/foundation_sdk/context_envelope.py", b"_public_key(public_key_jwk).verify(", b"_public_key(public_key_jwk).not_called("),
        ("typescript_tarball", "package/dist/jws.js", b"ed25519.verify(", b"ed25519.notCalled("),
        ("typescript_tarball", "package/dist/identity-context.js", b"ed25519.verify(", b"ed25519.notCalled("),
        ("typescript_tarball", "package/dist/context-envelope.js", b"ed25519.verify(", b"ed25519.notCalled("),
    ],
)
def test_signature_verification_bypass_fails(artifacts, tmp_path, artifact, suffix, old, new):
    original = Path(artifacts[artifact])
    mutated = replace_entry(original, tmp_path / original.name, suffix, old, new)
    run_injection(artifacts, artifact, mutated, tmp_path, "signature_verification_required")


@pytest.mark.parametrize(
    "relative,content,rule,replacement",
    [
        ("sdks/python/src/foundation_sdk/workload_jws.py", b"\nskip_signature_verification = True\n", "signature_verification_switch", None),
        ("sdks/python/src/foundation_sdk/embedded.py", ('JWK = {"d":"' + PRIVATE_D + '"}\n').encode(), "private_jwk", None),
        ("sdks/typescript/src/trust.ts", b'export const root = "foundation-registration-test-root";\n', "test_only_key_material", None),
        ("sdks/typescript/src/remote.ts", b'export const header = "{\\"x5u\\":\\"https://keys.invalid/root.pem\\"}";\n', "remote_key_fetch", None),
        ("sdks/typescript/src/runtime.ts", b'import "./conformance.js";\n', "conformance_import", None),
        ("sdks/python/src/foundation_sdk/generator/generate.py", b"# generator\n", "contract_generator", None),
        ("sdks/typescript/src/jws.test.ts", b"export {};\n", "tests_or_fixtures", None),
        ("sdks/python/src/foundation_sdk/workload_jws.py", b"", "signature_verification_required", (b"public_key.verify(", b"public_key.not_called(")),
        ("sdks/python/src/foundation_sdk/identity_context.py", b"", "signature_verification_required", (b"_public_key(public_jwk).verify(", b"_public_key(public_jwk).not_called(")),
        ("sdks/python/src/foundation_sdk/context_envelope.py", b"", "signature_verification_required", (b"_public_key(public_key_jwk).verify(", b"_public_key(public_key_jwk).not_called(")),
        ("sdks/typescript/src/jws.ts", b"", "signature_verification_required", (b"ed25519.verify(", b"ed25519.notCalled(")),
        ("sdks/typescript/src/identity-context.ts", b"", "signature_verification_required", (b"ed25519.verify(", b"ed25519.notCalled(")),
        ("sdks/typescript/src/context-envelope.ts", b"", "signature_verification_required", (b"ed25519.verify(", b"ed25519.notCalled(")),
    ],
)
def test_forbidden_production_source_samples_fail(tmp_path, relative, content, rule, replacement):
    for language in ("python", "typescript"):
        shutil.copytree(REPOSITORY / f"sdks/{language}/src", tmp_path / f"sdks/{language}/src")
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if replacement:
        original = path.read_bytes()
        assert replacement[0] in original
        path.write_bytes(original.replace(*replacement))
    else:
        path.write_bytes(path.read_bytes() + content if path.exists() else content)
    result = inspect_sources(tmp_path)
    assert rule in {finding["rule"] for finding in result["findings"]}
