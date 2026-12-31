"""Closed, secret-free component/image/database/config/commit evidence record."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "foundation-integration.components.v1"
EXPECTED_IMAGES = {
    "postgres": (
        "docker.io/library/postgres:17.12@"
        "sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57"
    ),
    "keycloak": (
        "quay.io/keycloak/keycloak:26.8.4@"
        "sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
    ),
}
PROVISIONED_ROLES = (
    "foundation_core_app",
    "foundation_keycloak",
    "foundation_migrator",
    "foundation_trust_publisher",
)
UNCOVERED = [
    "authorization/PEP/Policy/DataScope/Decision, PolicyBundle/EffectiveActionDescriptor, PolicyAttestation/FenceAttestation",
    "other frozen /v1/foundation/** endpoints (capabilities, bootstrap, sync, fence, manifests, workload-registrations, approvals, grants, audit, usage, delegation)",
    "session revoke fence advance and signed Revocation log",
    "production KMS/HSM, TLS termination, HA, backup/PITR, production secret manager, deployment and GA",
    "Portal Web/@foundation/sdk-web, multi-tenant/issuer routing, full OIDC discovery/JWKS rotation, delegation/multi-hop",
    "real SDK Runtime bootstrap/attestation/snapshot/readiness and production BootstrapAuthority",
]


def sha256_text(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _git(repo_root: Path, args: list[str]) -> str | None:
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            text=True,
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    value = result.stdout.strip()
    return value or None


def git_metadata(repo_root: Path = REPO_ROOT) -> dict[str, str | None]:
    return {
        "commit": _git(repo_root, ["rev-parse", "HEAD"]),
        "tree": _git(repo_root, ["rev-parse", "HEAD^{tree}"]),
    }


def _command_version(argv: list[str]) -> str | None:
    try:
        result = subprocess.run(argv, text=True, capture_output=True, check=False, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (result.stdout or result.stderr or "").strip().splitlines()
    if not text:
        return None
    match = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", text[0])
    return match.group(1) if match else text[0]


def toolchain_versions() -> dict[str, str | None]:
    return {
        "python": _command_version([sys.executable, "--version"]),
        "node": _command_version(["node", "--version"]),
        "uv": _command_version(["uv", "--version"]),
    }


def _load_json(path: Path | None) -> Any:
    if path is None or not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def images_from_compose(compose_config: Mapping[str, Any] | None) -> dict[str, str | None]:
    if not isinstance(compose_config, Mapping):
        return {"postgres": None, "keycloak": None}
    services = compose_config.get("services")
    if not isinstance(services, Mapping):
        return {"postgres": None, "keycloak": None}
    result: dict[str, str | None] = {}
    for name in ("postgres", "keycloak"):
        service = services.get(name)
        image = service.get("image") if isinstance(service, Mapping) else None
        result[name] = str(image) if isinstance(image, str) else None
    return result


def database_section(
    *,
    migrate_first: Mapping[str, Any] | None,
    migrate_second: Mapping[str, Any] | None,
    health: Mapping[str, Any] | None,
    trust_revision: str,
    trust_bundle_content_digest: str,
    trust_root_digest: str,
) -> dict[str, Any]:
    return {
        "applied_versions_first": list(migrate_first.get("applied_versions", [])) if migrate_first else None,
        "applied_versions_second": list(migrate_second.get("applied_versions", [])) if migrate_second else None,
        "head": migrate_first.get("head") if migrate_first else None,
        "schema_fingerprint": migrate_first.get("schema_fingerprint") if migrate_first else None,
        "health": {
            "status": health.get("status"),
            "user": health.get("user"),
            "applied_count": health.get("applied_count"),
            "head": health.get("head"),
            "server_version": health.get("server_version"),
            "database": health.get("database"),
        }
        if health
        else None,
        "provisioned_roles": list(PROVISIONED_ROLES),
        "trust_revision": trust_revision,
        "trust_bundle_content_digest": trust_bundle_content_digest,
        "trust_root_digest": trust_root_digest,
    }


def config_section(state: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "api": {
            "profile": "isolated-test",
            "bind_host": "127.0.0.1",
            "tenant_id": str(state["tenant_id"]),
            "api_audience": str(state["api_audience"]),
            "admin_client_ids": [
                str(state["admin_client_id"]),
                str(state["admin_allowlist_unmapped_client_id"]),
            ],
            "trust_domain": str(state["trust_domain"]),
            "root_pin_file": str(state["root_pin_file"]),
            "root_pin_fields": [
                "min_root_revision",
                "public_key_jwk",
                "public_key_thumbprint",
                "root_digest",
                "root_id",
                "trust_domain",
            ],
            "min_trust_revision": str(state["min_trust_revision"]),
            "oidc_issuer": str(state["issuer"]),
            "db_user": "foundation_core_app",
            "db_password": "[REDACTED]",
        },
        "worker": {
            "profile": "isolated-local",
            "scope_config_file": str(state["scope_config_file"]),
            "operator_caller_id": str(state["operator_caller_id"]),
            "evidence_observer": "foundation-t15-fixture",
            "db_user": "foundation_core_app",
        },
        "bff": {
            "profile": "isolated-test",
            "workload_id": str(state["workload_id"]),
            "workload_issuer": str(state["workload_issuer"]),
            "workload_kid": str(state["workload_kid"]),
            "actor_kid": str(state["actor_kid"]),
            "trust_domain": str(state["trust_domain"]),
            "api_audience": str(state["api_audience"]),
            "client_secret_file": str(state["client_secret_file"]),
            "client_secret": "[REDACTED]",
        },
        "view_api": {
            "profile": "isolated-test",
            "workload_id": str(state["view_workload_id"]),
            "workload_issuer": str(state["view_workload_issuer"]),
            "workload_kid": str(state["view_workload_kid"]),
            "trust_domain": str(state["trust_domain"]),
            "audience": str(state["api_audience"]),
        },
        "secrets": {
            "db_password_file": "[REDACTED PATH]",
            "client_secrets": "[REDACTED]",
            "private_key_jwk_d": "[REDACTED]",
        },
    }


def fixtures_section(state: Mapping[str, Any], *, session_id: str | None) -> dict[str, Any]:
    return {
        "primary_realm": str(state["primary_realm"]),
        "secondary_realm": str(state["secondary_realm"]),
        "short_realm": str(state["short_realm"]),
        "tenant_id": str(state["tenant_id"]),
        "other_tenant_id": str(state["other_tenant_id"]),
        "clients": {
            "bff": str(state["client_id"]),
            "consumer": str(state["consumer_client_id"]),
            "admin": str(state["admin_client_id"]),
            "other": str(state["other_client_id"]),
            "unmapped": str(state["unmapped_client_id"]),
            "no_audience": str(state["no_audience_client_id"]),
            "saga": str(state["saga"]["client_id"]),
        },
        "client_mapping_ids": {
            "login": str(state["login_client_mapping_id"]),
            "admin": str(state["admin_client_mapping_id"]),
            "consumer": str(state["consumer_client_mapping_id"]),
            "other": str(state["other_client_mapping_id"]),
            "saga": str(state["saga"]["mapping_id"]),
        },
        "trust_domain": str(state["trust_domain"]),
        "trust_revision": str(state["trust_revision"]),
        "trust_root_id": str(state["root_id"]),
        "saga_id": str(state["saga"]["saga_id"]),
        "session_id_digest": sha256_text(session_id) if session_id else None,
        "raw_subject_digest": sha256_text(str(state["subject"])),
    }


def build_record(
    *,
    state: Mapping[str, Any] | None = None,
    config: Mapping[str, Any] | None = None,
    fixtures: Mapping[str, Any] | None = None,
    migrate_first: Mapping[str, Any] | None = None,
    migrate_second: Mapping[str, Any] | None = None,
    health: Mapping[str, Any] | None = None,
    compose_config: Mapping[str, Any] | None = None,
    trust_bundle: Mapping[str, Any] | None = None,
    trust_revision: str | None = None,
    trust_bundle_content_digest: str | None = None,
    trust_root_digest: str | None = None,
    results: Mapping[str, Any] | None = None,
    residuals: Mapping[str, Any] | None = None,
    session_id: str | None = None,
    repo_root: Path = REPO_ROOT,
    workflow_run: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    git = git_metadata(repo_root)
    bundle = trust_bundle or {}
    if state is not None:
        config_value: Mapping[str, Any] = config_section(state)
        fixtures_value: Mapping[str, Any] = fixtures_section(state, session_id=session_id)
        revision_value = str(state["trust_revision"])
        content_digest_value = str(bundle.get("content_digest", ""))
        roots = bundle.get("roots")
        root_digest_value = (
            str((roots or [{}])[0].get("root_digest", "")) if isinstance(roots, list) else ""
        )
    else:
        config_value = dict(config or {})
        fixtures_value = dict(fixtures or {})
        revision_value = str(trust_revision or "")
        content_digest_value = str(trust_bundle_content_digest or "")
        root_digest_value = str(trust_root_digest or "")
    record: dict[str, Any] = {
        "schema": SCHEMA,
        "commit": git["commit"],
        "tree": git["tree"],
        "workflow_run": dict(workflow_run) if workflow_run else None,
        "toolchain": toolchain_versions(),
        "images": images_from_compose(compose_config),
        "database": database_section(
            migrate_first=migrate_first,
            migrate_second=migrate_second,
            health=health,
            trust_revision=revision_value,
            trust_bundle_content_digest=content_digest_value,
            trust_root_digest=root_digest_value,
        ),
        "config": config_value,
        "fixtures": fixtures_value,
        "results": dict(results) if results else {},
        "cleanup": dict(residuals) if residuals else {"status": "pending"},
        "uncovered": UNCOVERED,
    }
    return record


def redaction_problems(record: Mapping[str, Any], secrets: list[str]) -> list[str]:
    text = json.dumps(record, ensure_ascii=True, sort_keys=True)
    problems = [f"secret value leaked ({len(value)} chars)" for value in secrets if value and len(value) >= 8 and value in text]
    for marker in ("PRIVATE KEY", '"d":', "access_token", "refresh_token", "id_token", "Bearer ", "cookie"):
        if marker in text:
            problems.append(f"forbidden marker present: {marker}")
    return problems


def summarize(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "status": "ok",
        "schema": record["schema"],
        "commit": record["commit"],
        "tree": record["tree"],
        "toolchain": record["toolchain"],
        "images": record["images"],
        "database": {
            "applied_versions_first": record["database"]["applied_versions_first"],
            "applied_versions_second": record["database"]["applied_versions_second"],
            "head": record["database"]["head"],
            "health_user": (record["database"]["health"] or {}).get("user"),
            "trust_revision": record["database"]["trust_revision"],
            "trust_bundle_content_digest": record["database"]["trust_bundle_content_digest"],
        },
        "config_sections": sorted(record["config"]),
        "fixture_realms": [
            record["fixtures"]["primary_realm"],
            record["fixtures"]["secondary_realm"],
            record["fixtures"]["short_realm"],
        ],
        "results_keys": sorted(record["results"]),
        "cleanup": record["cleanup"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="component_record")
    parser.add_argument("--state")
    parser.add_argument("--record-base")
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--session-id")
    parser.add_argument("--trust-bundle-file")
    args = parser.parse_args(argv)
    if not args.state and not args.record_base:
        parser.error("--state or --record-base is required")
    evidence = Path(args.evidence_dir)
    migrate_first = _load_json(evidence / "migrate-first.json")
    migrate_second = _load_json(evidence / "migrate-second.json")
    health = _load_json(evidence / "health.json")
    compose_config = _load_json(evidence / "compose-config.json")
    results = _load_json(evidence / "results.json")
    residuals = _load_json(evidence / "residuals.json")
    trust_bundle = _load_json(Path(args.trust_bundle_file)) if args.trust_bundle_file else None
    workflow_run = {
        "id": __import__("os").environ.get("GITHUB_RUN_ID"),
        "sha": __import__("os").environ.get("GITHUB_SHA"),
        "ref": __import__("os").environ.get("GITHUB_REF"),
    } if __import__("os").environ.get("GITHUB_RUN_ID") else None
    if args.state:
        state = json.loads(Path(args.state).read_text(encoding="utf-8"))
        record = build_record(
            state=state,
            migrate_first=migrate_first,
            migrate_second=migrate_second,
            health=health,
            compose_config=compose_config,
            trust_bundle=trust_bundle,
            results=results or {},
            residuals=residuals,
            session_id=args.session_id,
            workflow_run=workflow_run,
        )
    else:
        base = json.loads(Path(args.record_base).read_text(encoding="utf-8"))
        trust = base.get("trust") or {}
        record = build_record(
            config=base.get("config"),
            fixtures=base.get("fixtures"),
            trust_revision=trust.get("trust_revision"),
            trust_bundle_content_digest=trust.get("bundle_content_digest"),
            trust_root_digest=trust.get("root_digest"),
            migrate_first=migrate_first,
            migrate_second=migrate_second,
            health=health,
            compose_config=compose_config,
            results=results or {},
            residuals=residuals,
            workflow_run=workflow_run,
        )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, ensure_ascii=True, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summarize(record), ensure_ascii=True, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
