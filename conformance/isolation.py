from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import sys
import tarfile
import tempfile
from typing import Any
import zipfile

from common import ARTIFACT_ENV, artifact_metadata, prepare_artifacts, run, sha256


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
PYTHON_DEPENDENCIES = sorted([
    "cryptography==46.0.3",
    "jsonschema==4.26.0",
    "rfc3986-validator==0.1.1",
    "rfc8785==0.1.4",
])
NODE_DEPENDENCIES = {
    "@humanwhocodes/momoa": "3.3.13",
    "@noble/curves": "2.0.1",
    "@noble/hashes": "2.0.1",
    "ajv": "8.20.0",
    "ajv-formats": "3.0.1",
    "canonicalize": "5.1.0",
}
PYTHON_EXPORTS = {
    "ACTOR_ASSERTION_DIGEST_DOMAIN",
    "ACTOR_CONTEXT_DIGEST_DOMAIN",
    "APPROVAL_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN",
    "ActionDescriptor",
    "ActorAssertion",
    "ActorAssertionReference",
    "ActorAssertionTrustView",
    "ActorAssertionVerification",
    "ActorAssertionVerificationEvidence",
    "ActorContext",
    "ApiDescriptor",
    "ApiOperation",
    "ApprovalRequestDerivation",
    "ApprovalRequestOperation",
    "AssertionActorContext",
    "AssertionExecutionFacts",
    "CompatibilityResult",
    "ContractError",
    "DataSchema",
    "DELEGATION_CHAIN_DIGEST_DOMAIN",
    "DELEGATION_GRANT_DIGEST_DOMAIN",
    "DelegationChainValidation",
    "DelegationGrant",
    "DelegationProofTrustView",
    "EFFECTIVE_ACTION_DIGEST_DOMAIN",
    "EVENT_SCHEMA_DIGEST_DOMAIN",
    "EXECUTION_CONTEXT_DIGEST_DOMAIN",
    "EXTERNAL_SUBJECT_DIGEST_DOMAIN",
    "EffectiveActionDescriptor",
    "EffectiveActionValidation",
    "EnvironmentBinding",
    "EventDescriptor",
    "EventSchema",
    "ExecutionContext",
    "ExternalSubject",
    "FIELD_PROJECTION_DIGEST_DOMAIN",
    "FieldProjection",
    "HookDescriptor",
    "IdentityMaterial",
    "MANIFEST_DIGEST_DOMAIN",
    "MANIFEST_SET_DIGEST_DOMAIN",
    "PRINCIPAL_CONTEXT_DIGEST_DOMAIN",
    "Manifest",
    "ManifestSet",
    "ManifestSetValidation",
    "ManifestSubmission",
    "ManifestValidation",
    "MicrofrontendCSP",
    "MicrofrontendDescriptor",
    "NamespaceOwnership",
    "NamespaceOwnershipValidation",
    "PrincipalContext",
    "RegistrationFacts",
    "ReconciliationDescriptor",
    "ResourceAttribute",
    "ResourceDescriptor",
    "SdkRequirement",
    "UsageMeterDescriptor",
    "WorkloadDescriptor",
    "WorkloadRegistrationDescriptor",
    "WorkloadRegistrationDescriptorPreimage",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "actor_assertion_digest",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "check_manifest_submission",
    "delegation_chain_digest",
    "delegation_grant_digest",
    "derive_approval_request",
    "descriptor_digest",
    "effective_action_digest",
    "event_schema_digest",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "manifest_digest",
    "map_error",
    "parse_json",
    "parse_time",
    "principal_context_digest",
    "required_effective_category",
    "registration_facts_digest",
    "sign_actor_assertion",
    "sign_delegation_grant",
    "sign_workload_registration_descriptor",
    "validate_actor_context",
    "validate_descriptor",
    "validate_delegation_chain",
    "validate_effective_action",
    "validate_manifest",
    "validate_manifest_set",
    "validate_namespace_ownership",
    "validate_registration_facts",
    "validate_urn",
    "verify_actor_assertion",
    "verify_workload_registration_descriptor",
}
NODE_EXPORTS = {
    "ContractError",
    "actorAssertionDigest",
    "actorAssertionMaterial",
    "canonicalize",
    "checkCompatibility",
    "checkManifestSubmission",
    "delegationBodyDigest",
    "delegationChainDigest",
    "deriveApprovalRequest",
    "descriptorDigest",
    "effectiveActionDigest",
    "eventSchemaDigest",
    "executionContextDigest",
    "executionContextMaterial",
    "externalSubjectDigest",
    "externalSubjectMaterial",
    "fieldProjectionDigest",
    "fieldProjectionMaterial",
    "manifestDigest",
    "mapError",
    "parseUrn",
    "principalContextDigest",
    "principalContextMaterial",
    "registrationFactsDigest",
    "requiredEffectiveCategory",
    "signActorAssertion",
    "signDelegation",
    "signWorkloadRegistrationDescriptor",
    "validateActorContext",
    "validateCompactShape",
    "validateDelegationChain",
    "validateDescriptor",
    "validateEffectiveAction",
    "validateEventType",
    "validateFieldProjection",
    "validateManifest",
    "validateManifestSet",
    "validateNamespaceOwnership",
    "validateRegistrationFacts",
    "validateUrn",
    "verifyActorAssertion",
    "verifyWorkloadRegistrationDescriptor",
}
NONPRODUCTION_SOURCES = {
    "sdks/python/src/foundation_sdk/conformance_probe.py",
    "sdks/typescript/src/conformance.ts",
    "sdks/typescript/src/test-only-trust.ts",
}
CODE_SUFFIXES = {".py", ".js", ".ts", ".json", ".jwk", ".key", ".pem"}
PYTHON_CACHE_SUFFIXES = {".pyc", ".pyo"}
CONTENT_RULES = [
    ("private_key", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    ("private_jwk", re.compile(rb"[\"']d[\"']\s*:\s*[\"'][A-Za-z0-9_-]{43}[\"']")),
    ("conformance_import", re.compile(rb"(?:from|import|require\s*\()[^\r\n]{0,180}conformance", re.I)),
    ("remote_key_fetch", re.compile(rb"\bfetch\s*\(|\burllib\.request\b|\b(?:requests|httpx)\.(?:get|post|put|request)\s*\(|\bnode:(?:http|https|net)\b|\b(?:jku|x5u)\b[^\r\n]{0,240}(?:https?:|\/\/)", re.I)),
    ("test_only_material", re.compile(rb"\btest[-_ ]only(?:[-_ ](?:private[-_ ]jwk|trust|root|key))?\b", re.I)),
    ("fake_foundation", re.compile(rb"fake[-_ ]?foundation", re.I)),
    ("allow_all_pep", re.compile(rb"\bAllowAll(?:PEP|PolicyEnforcementPoint)?\b|allow_all_pep", re.I)),
    ("fixed_tenant_provider", re.compile(rb"FixedTenantProvider|fixed_tenant_provider", re.I)),
    ("signature_verification_switch", re.compile(rb"disable[_-]?(?:jws[_-]?)?(?:signature[_-]?)?verif|skip[_-]?(?:jws|signature)[_-]?verif|allow[_-]?unsigned", re.I)),
]
UNCOVERED = [
    "Envelope/AuthorizationScope、Policy/Trust/Fence/Approval 与 HTTP 实装",
    "真实 IdP 与当前身份/撤销持久化",
    "extensions/evidence_extensions 的外部 namespace 注册权威校验",
    "HTTP、Event、Audit、Usage 全量路径与真实组件",
    "真实 Foundation/Fence/Core、生产 TrustBundle/bootstrap 与真实注册签名密钥管理",
    "registration_revision 首次分配值、并发和恢复分配规则",
    "完整 L2/L3 互操作、生产部署、生产准入与真实副作用",
    "安全、性能、灾备与容量验证",
    "签名发布、包仓库发布、供应链准入与 GA",
]


def _entries(path: Path) -> dict[str, bytes]:
    result = {}
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if name.startswith("/") or ".." in PurePosixPath(name).parts or name in result:
                    raise RuntimeError(f"unsafe or duplicate wheel entry: {name}")
                result[name] = archive.read(info)
    else:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                if member.isdir():
                    continue
                name = member.name
                if not member.isfile() or name.startswith("/") or ".." in PurePosixPath(name).parts or name in result:
                    raise RuntimeError(f"unsafe, non-regular or duplicate tar entry: {name}")
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise RuntimeError(f"cannot read tar entry: {name}")
                result[name] = extracted.read()
    return result


def _finding(artifact: str, rule: str, path: str, detail: str) -> dict[str, str]:
    return {"artifact": artifact, "rule": rule, "path": path, "detail": detail}


def _path_findings(artifact: str, name: str) -> list[dict[str, str]]:
    parts = [part.lower() for part in PurePosixPath(name).parts]
    basename = parts[-1]
    rules = []
    if any(part in {"test", "tests", "fixture", "fixtures", "vector", "vectors", "conformance"} for part in parts) or basename.startswith(("test_", "test-")) or ".test." in basename or ".spec." in basename:
        rules.append("tests_or_fixtures")
    if any("conformance" in part for part in parts):
        rules.append("conformance_runner")
    if any(part in {"generator", "foundation_sdk_generator", "foundation_contract"} or part.endswith("_generator") for part in parts):
        rules.append("contract_generator")
    if "test-only" in basename or "test_only" in basename:
        rules.append("test_only_material")
    if basename == "workload-registration-jws.json":
        rules.append("test_vectors")
    if basename in {"root.pem", "root.key", "root-private.pem", "test-root.pem", "private.key"}:
        rules.append("test_root")
    return [_finding(artifact, rule, name, "forbidden runtime path") for rule in rules]


def _golden_key_markers() -> list[bytes]:
    markers = set()
    paths = [
        REPOSITORY / "contract/generated/vectors/workload-registration-jws.json",
        REPOSITORY / "contract/generated/vectors/identity-context.json",
    ]
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        for vector in document["vectors"]:
            inputs = vector.get("input", {})
            private = inputs.get("test_only_private_jwk")
            if private:
                markers.add(private["d"])
            trust = inputs.get("test_only_trust")
            if trust:
                markers.add(trust.get("profile", ""))
                markers.update({trust.get("kid", ""), trust.get("public_key_jwk", {}).get("x", "")})
                for key in trust.get("keys", ()):
                    markers.update({key.get("root_id", ""), key.get("kid", ""), key.get("public_key_jwk", {}).get("x", "")})
            delegation_trust = inputs.get("test_only_proof_trust")
            if delegation_trust:
                for key in delegation_trust.get("keys", {}).values():
                    markers.update({key.get("public_key_jwk", {}).get("x", "")})
    return sorted(marker.encode("utf-8") for marker in markers if marker)


def _scan_content(artifact: str, entries: dict[str, bytes], key_markers: list[bytes]) -> list[dict[str, str]]:
    findings = []
    for name, content in entries.items():
        findings.extend(_path_findings(artifact, name))
        for marker in key_markers:
            if marker in content:
                findings.append(_finding(artifact, "test_only_key_material", name, "independent JWS golden key/root marker in runtime content"))
        if PurePosixPath(name).suffix.lower() not in CODE_SUFFIXES:
            continue
        for rule, pattern in CONTENT_RULES:
            if pattern.search(content):
                findings.append(_finding(artifact, rule, name, "forbidden production content"))
    return findings


def _signature_verification_findings(artifact: str, entries: dict[str, bytes]) -> list[dict[str, str]]:
    findings = []
    for name, content in entries.items():
        marker = None
        if name.endswith("foundation_sdk/workload_jws.py"):
            marker = b"public_key.verify("
        elif name.endswith("foundation_sdk/identity_context.py"):
            marker = b"_public_key(public_jwk).verify("
        elif name.endswith("/dist/jws.js") or name == "sdks/typescript/src/jws.ts":
            marker = b"ed25519.verify("
        elif name.endswith("/dist/identity-context.js") or name == "sdks/typescript/src/identity-context.ts":
            marker = b"ed25519.verify("
        if marker is not None and marker not in content:
            findings.append(_finding(artifact, "signature_verification_required", name, f"required cryptographic verification call is absent: {marker.decode()}"))
    return findings


def _is_python_bytecode_cache(path: Path) -> bool:
    return "__pycache__" in path.parts or path.suffix in PYTHON_CACHE_SUFFIXES


def inspect_sources(repository: Path = REPOSITORY) -> dict[str, Any]:
    roots = [repository / "sdks/python/src", repository / "sdks/typescript/src"]
    entries = {}
    for root in roots:
        for path in sorted(
            item for item in root.rglob("*")
            if item.is_file() and not _is_python_bytecode_cache(item)
        ):
            relative = path.relative_to(repository).as_posix()
            if relative in NONPRODUCTION_SOURCES:
                continue
            entries[relative] = path.read_bytes()
    required = {
        "sdks/python/src/foundation_sdk/manifest.py",
        "sdks/python/src/foundation_sdk/identity_context.py",
        "sdks/python/src/foundation_sdk/workload_jws.py",
        "sdks/typescript/src/identity-context.ts",
        "sdks/typescript/src/jws.ts",
        "sdks/typescript/src/manifest.ts",
    }
    findings = [
        _finding("production_sources", "missing_production_source", name, "required production source is absent")
        for name in sorted(required - entries.keys())
    ]
    findings.extend(_scan_content("production_sources", entries, _golden_key_markers()))
    findings.extend(_signature_verification_findings("production_sources", entries))
    return {
        "findings": findings,
        "inventory": {
            "files": sorted(entries),
            "file_count": len(entries),
            "required_production_sources": sorted(required),
            "nonproduction_exclusions": sorted(NONPRODUCTION_SOURCES),
        },
    }


def _metadata(entries: dict[str, bytes], suffix: str) -> Any:
    names = [name for name in entries if name.endswith(suffix)]
    if len(names) != 1:
        raise RuntimeError(f"expected one {suffix} metadata file, got {names}")
    return BytesParser().parsebytes(entries[names[0]])


def _python_exports(entries: dict[str, bytes], suffix: str) -> set[str]:
    names = [name for name in entries if name.endswith(suffix)]
    if len(names) != 1:
        raise RuntimeError(f"expected one Python export file {suffix}")
    tree = ast.parse(entries[names[0]].decode("utf-8"), filename=names[0])
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets):
            return set(ast.literal_eval(node.value))
    raise RuntimeError("Python __all__ not found")


def _node_exports(source: bytes) -> set[str]:
    exports = set()
    for match in re.finditer(rb"(?m)^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", source):
        exports.add(match.group(1).decode("ascii"))
    for group in re.findall(rb"export\s*\{([^}]+)\}\s*from", source, re.S):
        for item in group.decode("utf-8").split(","):
            name = item.strip()
            if name:
                exports.add(name.split(" as ")[-1].strip())
    return exports


def inspect_artifacts(paths: dict[str, object]) -> dict[str, Any]:
    archives = {name: _entries(Path(paths[name])) for name in ARTIFACT_ENV}
    findings = []
    inventory = {}
    key_markers = _golden_key_markers()
    for name, entries in archives.items():
        findings.extend(_scan_content(name, entries, key_markers))
        findings.extend(_signature_verification_findings(name, entries))
        inventory[name] = {"entries": sorted(entries)}
    wheel = archives["python_wheel"]
    sdist = archives["python_sdist"]
    node = archives["typescript_tarball"]
    wheel_metadata = _metadata(wheel, ".dist-info/METADATA")
    sdist_metadata = _metadata(sdist, "/PKG-INFO")
    wheel_dependencies = sorted(wheel_metadata.get_all("Requires-Dist", []))
    sdist_dependencies = sorted(sdist_metadata.get_all("Requires-Dist", []))
    wheel_exports = _python_exports(wheel, "foundation_sdk/__init__.py")
    sdist_exports = _python_exports(sdist, "src/foundation_sdk/__init__.py")
    package_names = [name for name in node if name.endswith("/package.json")]
    if len(package_names) != 1:
        raise RuntimeError("npm tarball must contain one package.json")
    package = json.loads(node[package_names[0]])
    node_dependencies = package.get("dependencies")
    index_names = [name for name in node if name.endswith("/dist/index.js")]
    if len(index_names) != 1:
        raise RuntimeError("npm tarball must contain one dist/index.js")
    node_exports = _node_exports(node[index_names[0]])
    checks = {
        "python_wheel": {"dependencies": wheel_dependencies, "exports": sorted(wheel_exports)},
        "python_sdist": {"dependencies": sdist_dependencies, "exports": sorted(sdist_exports)},
        "typescript_tarball": {"dependencies": node_dependencies, "exports": sorted(node_exports), "export_map": package.get("exports"), "development_dependencies_not_installed": package.get("devDependencies", {})},
    }
    for artifact, dependencies in (("python_wheel", wheel_dependencies), ("python_sdist", sdist_dependencies)):
        if dependencies != PYTHON_DEPENDENCIES:
            findings.append(_finding(artifact, "production_dependencies", "METADATA", f"expected {PYTHON_DEPENDENCIES}, got {dependencies}"))
    if node_dependencies != NODE_DEPENDENCIES:
        findings.append(_finding("typescript_tarball", "production_dependencies", package_names[0], "npm production dependencies differ"))
    for artifact, exports in (("python_wheel", wheel_exports), ("python_sdist", sdist_exports)):
        if exports != PYTHON_EXPORTS:
            findings.append(_finding(artifact, "export_symbols", "__init__.py", f"unexpected exports: {sorted(exports)}"))
    if node_exports != NODE_EXPORTS:
        findings.append(_finding("typescript_tarball", "export_symbols", index_names[0], f"unexpected exports: {sorted(node_exports)}"))
    for artifact, entries in archives.items():
        jws_names = [name for name in entries if name.endswith("foundation_sdk/workload_jws.py") or name.endswith("/dist/jws.js")]
        if len(jws_names) != 1:
            findings.append(_finding(artifact, "missing_jws_artifact", "archive", f"expected one runtime JWS implementation, got {jws_names}"))
        manifest_names = [
            name for name in entries
            if name.endswith("foundation_sdk/manifest.py") or name.endswith("/dist/manifest.js")
        ]
        if len(manifest_names) != 1:
            findings.append(_finding(artifact, "missing_manifest_artifact", "archive", f"expected one runtime Manifest implementation, got {manifest_names}"))
        if artifact == "typescript_tarball":
            declarations = [name for name in entries if name.endswith("/dist/manifest.d.ts")]
            if len(declarations) != 1:
                findings.append(_finding(artifact, "missing_manifest_artifact", "archive", f"expected one Manifest declaration file, got {declarations}"))
    for name, values in checks.items():
        inventory[name].update(values)
    return {"findings": findings, "inventory": inventory}


def _source_digest(paths: list[Path]) -> dict[str, Any]:
    files = []
    for path in paths:
        if path.is_dir():
            files.extend(
                item for item in path.rglob("*")
                if item.is_file() and not _is_python_bytecode_cache(item)
            )
        else:
            files.append(path)
    entries = []
    aggregate = hashlib.sha256()
    for path in sorted(set(files)):
        relative = path.relative_to(REPOSITORY).as_posix()
        digest = sha256(path)
        entries.append({"path": relative, "sha256": digest})
        aggregate.update(relative.encode() + b"\0" + digest.encode() + b"\n")
    return {"algorithm": "path-sha256-v1", "digest": aggregate.hexdigest(), "files": entries}


def _versions() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "node": run(["node", "--version"], cwd=REPOSITORY).strip(),
        "uv": run(["uv", "--version"], cwd=REPOSITORY).strip(),
        "npm": run(["npm", "--version"], cwd=REPOSITORY).strip(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


PYTHON_CONSUMER = r'''
import json
import sys
from datetime import datetime, timezone
from foundation_sdk import (
    ContractError,
    actor_assertion_digest,
    canonicalize,
    check_manifest_submission,
    derive_approval_request,
    execution_context_digest,
    external_subject_digest,
    field_projection_digest,
    parse_time,
    principal_context_digest,
    registration_facts_digest,
    sign_workload_registration_descriptor,
    validate_effective_action,
    validate_actor_context,
    validate_delegation_chain,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_registration_facts,
    validate_urn,
    verify_actor_assertion,
    verify_workload_registration_descriptor,
)

golden_document = json.load(open(sys.argv[1], encoding="utf-8"))
golden = {item["vector_id"]: item for item in golden_document["vectors"]}
sign = golden["workload.jws.golden.sign-one"]
verify = golden["workload.jws.golden.verify-one"]
inputs = sign["input"]
signed = sign_workload_registration_descriptor(inputs["value"], private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ=inputs["typ"])
assert signed["signatures"] == sign["expected"]["jws"]
assert signed["descriptor_digest"] == sign["expected"]["digest"]
trust = verify["input"]["test_only_trust"]
class TrustView:
    def get_workload_registration_key(self, kid, *, issuer, effective_now):
        assert issuer == verify["input"]["issuer"]
        assert effective_now == datetime(2026, 1, 1, tzinfo=timezone.utc)
        return next(item["public_key_jwk"] for item in trust["keys"] if item["kid"] == kid)
verified = verify_workload_registration_descriptor(signed, trust_view=TrustView(), issuer=verify["input"]["issuer"], effective_now=datetime(2026, 1, 1, tzinfo=timezone.utc))
assert verified.payload.hex() == sign["expected"]["canonical_hex"]
assert list(verified.verified_kids) == verify["expected"]["verified_kids"]

registration_document = json.load(open(sys.argv[2], encoding="utf-8"))
registration_results = []
for vector in registration_document["vectors"]:
    inputs = vector["input"]
    assert vector["operation"] in {"registration_facts_read", "registration_facts_execute"}
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    try:
        facts = validate_registration_facts(inputs["value"], expected_manifest_digest=inputs["expected_manifest_digest"], expected_workload_id=inputs["expected_workload_id"], registration_facts_digest=inputs["registration_facts_digest"], executable=vector["operation"] == "registration_facts_execute")
    except ContractError as error:
        result["error_code"] = error.error_code
    else:
        result.update(canonical_hex=canonicalize(facts).hex(), digest=registration_facts_digest(facts), accepted=True, error_code=None)
    expected = vector["expected"]
    assert result["accepted"] is expected["accepted"], vector["vector_id"]
    assert result["error_code"] == expected["error_code"], vector["vector_id"]
    if result["accepted"]:
        assert result["canonical_hex"] == expected["canonical_hex"], vector["vector_id"]
        assert result["digest"] == expected["digest"], vector["vector_id"]
    else:
        assert result["canonical_hex"] is None and result["digest"] is None, vector["vector_id"]
    registration_results.append(result)
assert len(registration_results) == 25
assert len({item["vector_id"] for item in registration_results}) == 25
registration_accepted = sum(item["accepted"] for item in registration_results)
assert (registration_accepted, len(registration_results) - registration_accepted) == (7, 18)

manifest_document = json.load(open(sys.argv[3], encoding="utf-8"))
manifest_results = []
def projection(vector):
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if vector["operation"] == "manifest_submission":
        result["status"] = None
    elif vector["operation"] == "approval_request_derive":
        result.update(operation_digest=None, payload_digest=None)
    return result

for vector in manifest_document["vectors"]:
    operation = vector["operation"]
    inputs = vector["input"]
    result = projection(vector)
    try:
        if operation == "manifest_validate":
            checked = validate_manifest(inputs["value"], registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()), namespace_ownerships=inputs.get("namespace_ownerships", ()), effective_now=inputs.get("effective_now"))
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "manifest_submission":
            result["status"] = check_manifest_submission(inputs["value"], inputs["existing"]).status
        elif operation == "manifest_set_validate":
            checked = validate_manifest_set(inputs["value"])
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "effective_action_validate":
            checked = validate_effective_action(inputs["value"], manifest=inputs["manifest"], policy_approval_required=inputs.get("policy_approval_required", False), hook_approval_required=inputs.get("hook_approval_required", False), approval_request_effective=inputs.get("approval_request_effective"), registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()), namespace_ownerships=inputs.get("namespace_ownerships", ()), effective_now=inputs.get("effective_now"))
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "approval_request_derive":
            derived = derive_approval_request(**inputs)
            result.update(canonical_hex=derived.operation_canonical.hex(), digest=derived.operation_digest, operation_digest=derived.operation_digest, payload_digest=derived.payload_digest)
        elif operation == "urn_validate":
            result["canonical_hex"] = validate_urn(inputs["kind"], inputs["value"]).encode("utf-8").hex()
        elif operation == "namespace_validate":
            checked = validate_namespace_ownership(inputs["ownership"], kind=inputs["kind"], value=inputs["value"], effective_now=inputs["effective_now"])
            result["canonical_hex"] = checked.namespace.encode("utf-8").hex()
        else:
            raise ContractError("invalid_request", "unsupported installed Manifest operation")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            result["canonical_hex"] = None
            result["digest"] = None
            for field in ("status", "operation_digest", "payload_digest"):
                if field in result:
                    result[field] = None
    expected = vector["expected"]
    for field, value in expected.items():
        assert result[field] == value, (vector["vector_id"], field, result[field], value)
    if not result["accepted"]:
        assert all(result[field] is None for field in ("canonical_hex", "digest", "status", "operation_digest", "payload_digest") if field in result), vector["vector_id"]
    assert vector["forbidden_side_effects"] == ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]
    manifest_results.append(result)
assert len(manifest_results) == 103
assert len({item["vector_id"] for item in manifest_results}) == 103
manifest_accepted = sum(item["accepted"] for item in manifest_results)
assert (manifest_accepted, len(manifest_results) - manifest_accepted) == (27, 76)

identity_document = json.load(open(sys.argv[4], encoding="utf-8"))
identity_results = []
unordered_fields = {"org_unit_ids", "audience", "allowed_actions", "allowed_resource_types", "fields"}
def normalize(value, field=None, opaque=False):
    if isinstance(value, dict):
        return {key: normalize(child, key, opaque or key in {"extensions", "evidence_extensions"}) for key, child in value.items()}
    if isinstance(value, list):
        items = [normalize(child, field, opaque) for child in value]
        if not opaque and field in unordered_fields:
            unique = {canonicalize(child): child for child in items}
            return [unique[key] for key in sorted(unique)]
        return items
    return value

class ActorTrust:
    def __init__(self, value):
        assert value["test_only"] is True
        self.value = value
    def get_actor_assertion_key(self, kid, *, issuer, effective_now):
        if kid != self.value["kid"] or issuer != self.value["issuer"]:
            raise ContractError("integrity_error", "actor trust fixture mismatch")
        return self.value["public_key_jwk"]

class DelegationTrust:
    def __init__(self, value):
        assert value["test_only"] is True
        self.keys = value["keys"]
    def get_delegation_proof_key(self, kid, *, issuer, effective_now):
        item = self.keys.get(kid)
        if item is None:
            raise ContractError("integrity_error", "delegation trust fixture mismatch")
        if item["issuer"] != issuer:
            raise ContractError("unauthenticated", "delegation issuer is not registered")
        return item["public_key_jwk"], item["signer_principal_digest"], item["signer_workload_id"]

def identity_projection(vector):
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if vector["operation"] == "actor_context_validate":
        result.update(actor_context_digest=None, execution_digest=None)
    elif vector["operation"] == "actor_assertion_verify":
        result.update(actor_assertion_reference=None, actor_context_digest=None, execution_digest=None, verified_kid=None)
    elif vector["operation"] == "delegation_validate":
        result.update(chain_digest=None, chain_refs=None, remaining_depth=None)
    return result

for vector in identity_document["vectors"]:
    operation = vector["operation"]
    inputs = vector["input"]
    result = identity_projection(vector)
    try:
        if operation == "principal_context_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=principal_context_digest(value))
        elif operation == "execution_context_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=execution_context_digest(value))
        elif operation == "external_subject_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=external_subject_digest(value))
        elif operation == "field_projection_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=field_projection_digest(value))
        elif operation == "actor_assertion_digest":
            value = inputs["value"]
            body = {key: child for key, child in value.items() if key != "signatures"}
            result.update(canonical_hex=canonicalize(normalize(body)).hex(), digest=actor_assertion_digest(value))
        elif operation == "actor_context_validate":
            checked = validate_actor_context(inputs["value"])
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest, actor_context_digest=checked.digest, execution_digest=execution_context_digest(checked.value["execution"]))
        elif operation == "actor_assertion_verify":
            checked = verify_actor_assertion(inputs["value"], trust_view=ActorTrust(inputs["test_only_trust"]), expected_issuer=inputs["expected_issuer"], expected_audiences=inputs["expected_audiences"], effective_now=parse_time(inputs["effective_now"]))
            result.update(digest=checked.assertion_digest, actor_assertion_reference=checked.reference, actor_context_digest=checked.actor_context_digest, execution_digest=checked.execution_digest, verified_kid=checked.verified_kid)
        elif operation == "delegation_validate":
            checked = validate_delegation_chain(inputs["grants"], trust_view=DelegationTrust(inputs["test_only_proof_trust"]), expected_audiences=inputs["expected_audiences"], current_states=inputs["current_states"], principal_bindings=inputs["principal_bindings"], effective_now=parse_time(inputs["effective_now"]), revoked_delegation_ids=inputs.get("revoked_delegation_ids", ()))
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest, chain_digest=checked.digest, chain_refs=checked.projection["chain_refs"], remaining_depth=checked.projection["remaining_depth"])
        else:
            raise ContractError("invalid_request", "unsupported installed identity operation")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            for field in ("canonical_hex", "digest", "actor_assertion_reference", "actor_context_digest", "chain_digest", "chain_refs", "execution_digest", "remaining_depth", "verified_kid"):
                if field in result:
                    result[field] = None
    for field, value in vector["expected"].items():
        assert result[field] == value, (vector["vector_id"], field, result[field], value)
    assert vector["forbidden_side_effects"] == ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]
    identity_results.append(result)
assert len(identity_results) == 64
assert len({item["vector_id"] for item in identity_results}) == 64
identity_accepted = sum(item["accepted"] for item in identity_results)
assert (identity_accepted, len(identity_results) - identity_accepted) == (14, 50)
print(json.dumps({"status": "PASS", "signature_golden": True, "digest": verified.descriptor_digest, "registration_facts": {"vectors": 25, "accepted": registration_accepted, "rejected": 25 - registration_accepted}, "manifest": {"vectors": 103, "accepted": manifest_accepted, "rejected": 103 - manifest_accepted}, "identity_context": {"vectors": 64, "accepted": identity_accepted, "rejected": 64 - identity_accepted}}))
'''

NODE_CONSUMER = r'''
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import {
  ContractError,
  actorAssertionMaterial,
  canonicalize,
  checkManifestSubmission,
  deriveApprovalRequest,
  executionContextDigest,
  executionContextMaterial,
  externalSubjectMaterial,
  fieldProjectionMaterial,
  principalContextMaterial,
  registrationFactsDigest,
  signWorkloadRegistrationDescriptor,
  validateEffectiveAction,
  validateActorContext,
  validateDelegationChain,
  validateManifest,
  validateManifestSet,
  validateNamespaceOwnership,
  validateRegistrationFacts,
  validateUrn,
  verifyActorAssertion,
  verifyWorkloadRegistrationDescriptor,
} from "@foundation/sdk-core";

const goldenDocument = JSON.parse(await readFile(process.argv[2], "utf8"));
const golden = new Map(goldenDocument.vectors.map((item) => [item.vector_id, item]));
const sign = golden.get("workload.jws.golden.sign-one");
const verify = golden.get("workload.jws.golden.verify-one");
const inputs = sign.input;
const signed = signWorkloadRegistrationDescriptor(inputs.value, { privateKeyJwk: inputs.test_only_private_jwk, kid: inputs.kid, typ: inputs.typ });
assert.deepEqual(signed.signatures, sign.expected.jws);
assert.equal(signed.descriptor_digest, sign.expected.digest);
const trust = verify.input.test_only_trust;
const trustView = { getWorkloadRegistrationKey(kid, context) {
  assert.equal(context.issuer, verify.input.issuer);
  assert.equal(context.effectiveNow.toISOString(), "2026-01-01T00:00:00.000Z");
  return trust.keys.find((item) => item.kid === kid).public_key_jwk;
} };
const verified = verifyWorkloadRegistrationDescriptor(signed, { trustView, issuer: verify.input.issuer, effectiveNow: new Date(verify.input.effective_now) });
assert.equal(Buffer.from(verified.payload).toString("hex"), sign.expected.canonical_hex);
assert.deepEqual(verified.verifiedKids, verify.expected.verified_kids);

const registrationDocument = JSON.parse(await readFile(process.argv[3], "utf8"));
const registrationResults = [];
for (const vector of registrationDocument.vectors) {
  const inputs = vector.input;
  assert.ok(vector.operation === "registration_facts_read" || vector.operation === "registration_facts_execute");
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  try {
    const facts = validateRegistrationFacts(inputs.value, { expectedManifestDigest: inputs.expected_manifest_digest, expectedWorkloadId: inputs.expected_workload_id, registrationFactsDigest: inputs.registration_facts_digest, executable: vector.operation === "registration_facts_execute" });
    result.canonical_hex = Buffer.from(canonicalize(facts)).toString("hex");
    result.digest = registrationFactsDigest(facts);
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  const expected = vector.expected;
  assert.equal(result.accepted, expected.accepted, vector.vector_id);
  assert.equal(result.error_code, expected.error_code, vector.vector_id);
  if (result.accepted) {
    assert.equal(result.canonical_hex, expected.canonical_hex, vector.vector_id);
    assert.equal(result.digest, expected.digest, vector.vector_id);
  } else {
    assert.equal(result.canonical_hex, null, vector.vector_id);
    assert.equal(result.digest, null, vector.vector_id);
  }
  registrationResults.push(result);
}
assert.equal(registrationResults.length, 25);
assert.equal(new Set(registrationResults.map((item) => item.vector_id)).size, 25);
const registrationAccepted = registrationResults.filter((item) => item.accepted).length;
assert.equal(registrationAccepted, 7);

const manifestDocument = JSON.parse(await readFile(process.argv[4], "utf8"));
const manifestResults = [];
function projection(vector) {
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  if (vector.operation === "manifest_submission") result.status = null;
  if (vector.operation === "approval_request_derive") Object.assign(result, { operation_digest: null, payload_digest: null });
  return result;
}
for (const vector of manifestDocument.vectors) {
  const operation = vector.operation;
  const inputs = vector.input;
  const result = projection(vector);
  try {
    if (operation === "manifest_validate") {
      const checked = validateManifest(inputs.value, {
        registeredExtensionNamespaces: inputs.registered_extension_namespaces ?? [],
        namespaceOwnerships: inputs.namespace_ownerships ?? [],
        effectiveNow: inputs.effective_now,
      });
      Object.assign(result, { canonical_hex: Buffer.from(checked.canonical).toString("hex"), digest: checked.digest });
    } else if (operation === "manifest_submission") {
      result.status = checkManifestSubmission(inputs.value, inputs.existing).status;
    } else if (operation === "manifest_set_validate") {
      const checked = validateManifestSet(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(checked.canonical).toString("hex"), digest: checked.digest });
    } else if (operation === "effective_action_validate") {
      const checked = validateEffectiveAction(inputs.value, {
        manifest: inputs.manifest,
        policyApprovalRequired: inputs.policy_approval_required ?? false,
        hookApprovalRequired: inputs.hook_approval_required ?? false,
        approvalRequestEffective: inputs.approval_request_effective,
        registeredExtensionNamespaces: inputs.registered_extension_namespaces ?? [],
        namespaceOwnerships: inputs.namespace_ownerships ?? [],
        effectiveNow: inputs.effective_now,
      });
      Object.assign(result, { canonical_hex: Buffer.from(checked.canonical).toString("hex"), digest: checked.digest });
    } else if (operation === "approval_request_derive") {
      const derived = deriveApprovalRequest({
        targetScopeDigest: inputs.target_scope_digest,
        approvalRequestAction: inputs.approval_request_action,
        approvalOperation: inputs.approval_operation,
        targetFieldProjection: inputs.target_field_projection,
        approvalRequestFieldProjection: inputs.approval_request_field_projection,
      });
      Object.assign(result, { canonical_hex: Buffer.from(derived.operationCanonical).toString("hex"), digest: derived.operationDigest, operation_digest: derived.operationDigest, payload_digest: derived.payloadDigest });
    } else if (operation === "urn_validate") {
      result.canonical_hex = Buffer.from(validateUrn(inputs.kind, inputs.value), "utf8").toString("hex");
    } else if (operation === "namespace_validate") {
      const checked = validateNamespaceOwnership(inputs.ownership, { kind: inputs.kind, value: inputs.value, effectiveNow: inputs.effective_now });
      result.canonical_hex = Buffer.from(checked.namespace, "utf8").toString("hex");
    } else {
      throw new ContractError("invalid_request", "unsupported installed Manifest operation");
    }
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  } finally {
    if (!result.accepted) {
      result.canonical_hex = null;
      result.digest = null;
      for (const field of ["status", "operation_digest", "payload_digest"]) {
        if (Object.hasOwn(result, field)) result[field] = null;
      }
    }
  }
  for (const [field, value] of Object.entries(vector.expected)) assert.deepEqual(result[field], value, `${vector.vector_id}:${field}`);
  if (!result.accepted) {
    for (const field of ["canonical_hex", "digest", "status", "operation_digest", "payload_digest"]) {
      if (Object.hasOwn(result, field)) assert.equal(result[field], null, `${vector.vector_id}:${field}`);
    }
  }
  assert.deepEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]);
  manifestResults.push(result);
}
assert.equal(manifestResults.length, 103);
assert.equal(new Set(manifestResults.map((item) => item.vector_id)).size, 103);
const manifestAccepted = manifestResults.filter((item) => item.accepted).length;
assert.equal(manifestAccepted, 27);

const identityDocument = JSON.parse(await readFile(process.argv[5], "utf8"));
class ActorTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    this.value = value;
  }
  getActorAssertionKey(kid, context) {
    if (kid !== this.value.kid || context.issuer !== this.value.issuer) {
      throw new ContractError("integrity_error", "actor trust fixture mismatch");
    }
    return structuredClone(this.value.public_key_jwk);
  }
}
class DelegationTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    this.keys = value.keys;
  }
  getDelegationProofKey(kid, context) {
    const value = this.keys[kid];
    if (value === undefined) throw new ContractError("integrity_error", "delegation trust fixture mismatch");
    if (context.issuer !== value.issuer) throw new ContractError("unauthenticated", "delegation issuer is not registered");
    return [structuredClone(value.public_key_jwk), value.signer_principal_digest, value.signer_workload_id];
  }
}
function identityProjection(vector) {
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  if (vector.operation === "actor_context_validate") Object.assign(result, { actor_context_digest: null, execution_digest: null });
  if (vector.operation === "actor_assertion_verify") Object.assign(result, { actor_assertion_reference: null, actor_context_digest: null, execution_digest: null, verified_kid: null });
  if (vector.operation === "delegation_validate") Object.assign(result, { chain_digest: null, chain_refs: null, remaining_depth: null });
  return result;
}
const identityResults = [];
for (const vector of identityDocument.vectors) {
  const operation = vector.operation;
  const inputs = vector.input;
  const result = identityProjection(vector);
  try {
    if (operation === "principal_context_digest") {
      const value = principalContextMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "execution_context_digest") {
      const value = executionContextMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "external_subject_digest") {
      const value = externalSubjectMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "field_projection_digest") {
      const value = fieldProjectionMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "actor_assertion_digest") {
      const value = actorAssertionMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "actor_context_validate") {
      const value = validateActorContext(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest, actor_context_digest: value.digest, execution_digest: executionContextDigest(value.value.execution) });
    } else if (operation === "actor_assertion_verify") {
      const value = verifyActorAssertion(inputs.value, {
        trustView: new ActorTrust(inputs.test_only_trust),
        expectedIssuer: inputs.expected_issuer,
        expectedAudiences: inputs.expected_audiences,
        effectiveNow: new Date(inputs.effective_now),
      });
      Object.assign(result, { digest: value.assertionDigest, actor_assertion_reference: value.reference, actor_context_digest: value.actorContextDigest, execution_digest: value.executionDigest, verified_kid: value.verifiedKid });
    } else if (operation === "delegation_validate") {
      const value = validateDelegationChain(inputs.grants, {
        trustView: new DelegationTrust(inputs.test_only_proof_trust),
        expectedAudiences: inputs.expected_audiences,
        currentStates: inputs.current_states,
        principalBindings: inputs.principal_bindings,
        effectiveNow: new Date(inputs.effective_now),
        ...(inputs.revoked_delegation_ids === undefined ? {} : { revokedDelegationIds: inputs.revoked_delegation_ids }),
      });
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest, chain_digest: value.digest, chain_refs: value.projection.chain_refs, remaining_depth: value.projection.remaining_depth });
    } else {
      throw new ContractError("invalid_request", "unsupported installed identity operation");
    }
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  } finally {
    if (!result.accepted) {
      for (const field of ["canonical_hex", "digest", "actor_assertion_reference", "actor_context_digest", "chain_digest", "chain_refs", "execution_digest", "remaining_depth", "verified_kid"]) {
        if (Object.hasOwn(result, field)) result[field] = null;
      }
    }
  }
  for (const [field, value] of Object.entries(vector.expected)) assert.deepEqual(result[field], value, `${vector.vector_id}:${field}`);
  assert.deepEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]);
  identityResults.push(result);
}
assert.equal(identityResults.length, 64);
assert.equal(new Set(identityResults.map((item) => item.vector_id)).size, 64);
const identityAccepted = identityResults.filter((item) => item.accepted).length;
assert.equal(identityAccepted, 14);
console.log(JSON.stringify({ status: "PASS", signature_golden: true, digest: verified.descriptorDigest, registration_facts: { vectors: 25, accepted: registrationAccepted, rejected: 25 - registrationAccepted }, manifest: { vectors: 103, accepted: manifestAccepted, rejected: 103 - manifestAccepted }, identity_context: { vectors: 64, accepted: identityAccepted, rejected: 64 - identityAccepted } }));
'''


def _python_install(
    artifact: str, path: Path, golden: Path, manifest: Path, identity: Path, temporary: Path
) -> dict[str, Any]:
    directory = temporary / artifact
    directory.mkdir()
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH="", PYTHONNOUSERSITE="1", UV_CACHE_DIR=str(temporary / f"{artifact}-uv-cache"))
    python = directory / "venv/bin/python"
    run(["uv", "venv", "--python", sys.executable, str(directory / "venv")], cwd=directory, env=environment)
    command = ["uv", "pip", "install", "--python", str(python), "--no-cache", str(path)]
    run(command, cwd=directory, env=environment)
    consumer = directory / "consumer.py"
    consumer.write_text(PYTHON_CONSUMER, encoding="utf-8")
    registration = golden.with_name("registration-facts.json")
    output = run(
        [str(python), "-I", str(consumer), str(golden), str(registration), str(manifest), str(identity)],
        cwd=directory,
        env=environment,
    )
    return {"artifact": artifact, "sha256": sha256(path), "install_command": " ".join(command), "consumer": json.loads(output)}


def _node_install(path: Path, golden: Path, manifest: Path, identity: Path, temporary: Path) -> dict[str, Any]:
    directory = temporary / "typescript_tarball"
    directory.mkdir()
    (directory / "package.json").write_text(json.dumps({"private": True, "type": "module"}), encoding="utf-8")
    environment = dict(os.environ, NODE_PATH="", npm_config_cache=str(temporary / "npm-install-cache"))
    command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--package-lock=false", str(path)]
    run(command, cwd=directory, env=environment)
    consumer = directory / "consumer.mjs"
    consumer.write_text(NODE_CONSUMER, encoding="utf-8")
    registration = golden.with_name("registration-facts.json")
    output = run(
        ["node", str(consumer), str(golden), str(registration), str(manifest), str(identity)],
        cwd=directory,
        env=environment,
    )
    return {"artifact": "typescript_tarball", "sha256": sha256(path), "install_command": " ".join(command), "consumer": json.loads(output)}


def verify_installations(artifacts: dict[str, object]) -> list[dict[str, Any]]:
    golden = REPOSITORY / "contract/generated/vectors/workload-registration-jws.json"
    manifest = REPOSITORY / "contract/generated/vectors/manifest.json"
    identity = REPOSITORY / "contract/generated/vectors/identity-context.json"
    with tempfile.TemporaryDirectory(prefix="fc04b-isolated-consumers-") as directory:
        temporary = Path(directory)
        return [
            _python_install("python_wheel", Path(artifacts["python_wheel"]), golden, manifest, identity, temporary),
            _python_install("python_sdist", Path(artifacts["python_sdist"]), golden, manifest, identity, temporary),
            _node_install(Path(artifacts["typescript_tarball"]), golden, manifest, identity, temporary),
        ]


def _schema_metadata(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for artifact in catalog["artifacts"]:
        if artifact["kind"] != "json-schema":
            continue
        path = REPOSITORY / "contract/generated" / artifact["path"]
        actual = "sha256:" + sha256(path)
        if actual != artifact["sha256"]:
            raise RuntimeError(f"schema digest differs from catalog: {artifact['path']}")
        result.append({**artifact, "actual_sha256": actual})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect FC-04B production sources and actual isolated archives")
    parser.add_argument("--output", type=Path, default=HERE / "reports/isolation-report.json")
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    artifacts = prepare_artifacts(REPOSITORY)
    source_result = inspect_sources()
    archive_result = inspect_artifacts(artifacts)
    findings = [*source_result["findings"], *archive_result["findings"]]
    failed = bool(findings)
    installations = [] if failed else verify_installations(artifacts)
    catalog_path = REPOSITORY / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    manifest_document = json.loads((REPOSITORY / "contract/generated/vectors/manifest.json").read_text(encoding="utf-8"))
    manifest_accepted = sum(vector["expected"]["accepted"] for vector in manifest_document["vectors"])
    identity_document = json.loads((REPOSITORY / "contract/generated/vectors/identity-context.json").read_text(encoding="utf-8"))
    identity_accepted = sum(vector["expected"]["accepted"] for vector in identity_document["vectors"])
    # Isolation has a different report structure and deliberately declares no L0 report schema.
    report = {
        "status": "FAIL" if failed else "PASS",
        "kit": {"name": "S03-L0", "level": "S03/OP304 L0"},
        "scope": "Python/TypeScript Principal/Execution/Assertion/Delegation plus retained Manifest and T01 regression production sources, wheel/sdist/npm archives, dependencies, exports, forbidden material and isolated public-API consumers; no production admission",
        "git_head": run(["git", "rev-parse", "HEAD"], cwd=REPOSITORY).strip(),
        "catalog": {"path": str(catalog_path), "sha256": sha256(catalog_path), "catalog_version": catalog["catalog_version"], "catalog_digest": catalog["catalog_digest"]},
        "schemas": _schema_metadata(catalog),
        "manifest": {
            "vector_count": len(manifest_document["vectors"]),
            "accepted_count": manifest_accepted,
            "rejected_count": len(manifest_document["vectors"]) - manifest_accepted,
            "executed_by_isolated_consumers": 3,
        },
        "identity_context": {
            "vector_count": len(identity_document["vectors"]),
            "accepted_count": identity_accepted,
            "rejected_count": len(identity_document["vectors"]) - identity_accepted,
            "executed_by_isolated_consumers": 3,
        },
        "implementations": {
            "python": _source_digest([REPOSITORY / "sdks/python/src", REPOSITORY / "sdks/python/pyproject.toml", REPOSITORY / "sdks/python/uv.lock"]),
            "typescript": _source_digest([REPOSITORY / "sdks/typescript/src", REPOSITORY / "sdks/typescript/package.json", REPOSITORY / "sdks/typescript/package-lock.json", REPOSITORY / "sdks/typescript/tsconfig.json"]),
        },
        "source_inventory": source_result["inventory"],
        "artifacts": artifact_metadata(artifacts),
        "build": artifacts["build"],
        "install_verification": installations,
        "inventory": archive_result["inventory"],
        "findings": findings,
        "deployment": {"status": "UNCOVERED", "manifests": [], "reason": "No deployment manifest or production startup definition exists in this repository snapshot; this L0 report is not production admission"},
        "environment": _versions(),
        "time": {"started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()},
        "UNCOVERED": UNCOVERED,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status": report["status"], "findings": len(findings), "isolated_consumers": len(installations), "report": str(args.output), "sha256": sha256(args.output)}, ensure_ascii=False))
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, zipfile.BadZipFile, tarfile.TarError, json.JSONDecodeError) as error:
        print(f"FC-04B isolation FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
