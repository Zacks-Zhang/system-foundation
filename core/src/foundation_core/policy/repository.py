from __future__ import annotations

from typing import Any, Mapping

import psycopg
from psycopg.types.json import Jsonb

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core import db
from foundation_core.config import CoreConfig
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import (
    CheckpointRow,
    CompiledBundle,
    CompiledFragment,
    CompilerIdentity,
    FragmentRow,
    HeadRow,
    NormalizedRbacInput,
    RbacInputRow,
    RevisionRow,
    parse_revision,
)


def _scope_from_columns(row: Any) -> dict[str, Any]:
    return {
        "scope_type": str(row[0]),
        "tenant_id": None if row[1] is None else str(row[1]),
        "caller_id": None if row[2] is None else str(row[2]),
        "scope_key": str(row[3]),
    }


def _canonical_document(raw: bytes, label: str) -> dict[str, Any]:
    try:
        document = parse_json(raw)
    except ContractError:
        raise PolicyError("integrity_error", f"{label} is not canonical UTF-8 JSON") from None
    if not isinstance(document, dict):
        raise PolicyError("integrity_error", f"{label} must be a JSON object")
    try:
        if canonicalize(document) != raw:
            raise PolicyError("integrity_error", f"{label} bytes are not canonical JCS")
    except ContractError:
        raise PolicyError("integrity_error", f"{label} cannot be canonicalized") from None
    return document


def _same_instant(left: str, right: Any) -> bool:
    try:
        return parse_snapshot_time(left) == right
    except (ContractError, TypeError):
        return False


class PolicyRepository:
    """PostgreSQL persistence for immutable policy revisions, heads and checkpoints."""

    def __init__(self, config: CoreConfig) -> None:
        if config.db_user != "foundation_core_app":
            raise PolicyError("configuration_error", "policy repository requires foundation_core_app")
        self._config = config

    def connect(self, *, application_name: str) -> psycopg.Connection[Any]:
        return db.connect(self._config, application_name=application_name)

    @staticmethod
    def set_scope(connection: psycopg.Connection[Any], scope: Mapping[str, Any]) -> None:
        connection.execute(
            "SELECT set_config('foundation.tenant_id', %s, true)",
            (scope.get("tenant_id") or "",),
        )

    @staticmethod
    def lock_scope(connection: psycopg.Connection[Any], scope_key: str) -> None:
        connection.execute(
            "SELECT pg_advisory_xact_lock(foundation_policy.policy_scope_lock_key(%s))",
            (scope_key,),
        )

    @staticmethod
    def lock_compiler(connection: psycopg.Connection[Any], identity: CompilerIdentity) -> None:
        connection.execute(
            "SELECT pg_advisory_xact_lock(foundation_policy.policy_scope_lock_key(%s))",
            (f"compiler:{identity.owner}:{identity.version}",),
        )

    # ---- compiler revisions -------------------------------------------------
    @staticmethod
    def get_compiler_revision(
        connection: psycopg.Connection[Any], identity: CompilerIdentity
    ) -> tuple[str, bytes] | None:
        row = connection.execute(
            """
            SELECT definition_digest, canonical_bytes
            FROM foundation_policy.rbac_compiler_revisions
            WHERE compiler_owner = %s AND compiler_version = %s AND compiler_revision = %s
            """,
            (identity.owner, identity.version, identity.revision),
        ).fetchone()
        if row is None:
            return None
        return str(row[0]), bytes(row[1])

    @staticmethod
    def insert_compiler_revision(
        connection: psycopg.Connection[Any], identity: CompilerIdentity
    ) -> None:
        connection.execute(
            """
            INSERT INTO foundation_policy.rbac_compiler_revisions
              (compiler_owner, compiler_version, compiler_revision, definition_digest, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                identity.owner,
                identity.version,
                identity.revision,
                identity.definition_digest(),
                identity.definition_bytes(),
            ),
        )

    # ---- RBAC inputs --------------------------------------------------------
    @staticmethod
    def latest_rbac_input(
        connection: psycopg.Connection[Any], scope_key: str, *, for_update: bool = False
    ) -> RbacInputRow | None:
        suffix = " FOR UPDATE" if for_update else ""
        row = connection.execute(
            """
            SELECT scope_type, tenant_id, caller_id, scope_key, input_revision,
                   rbac_input_digest, canonical_bytes
            FROM foundation_policy.policy_rbac_inputs
            WHERE scope_key = %s
            ORDER BY input_revision DESC
            LIMIT 1
            """
            + suffix,
            (scope_key,),
        ).fetchone()
        if row is None:
            return None
        return RbacInputRow(
            scope=_scope_from_columns(row),
            input_revision=int(row[4]),
            rbac_input_digest=str(row[5]),
            canonical_bytes=bytes(row[6]),
        )

    @staticmethod
    def get_rbac_input(
        connection: psycopg.Connection[Any], scope_key: str, input_revision: int
    ) -> RbacInputRow | None:
        row = connection.execute(
            """
            SELECT scope_type, tenant_id, caller_id, scope_key, input_revision,
                   rbac_input_digest, canonical_bytes
            FROM foundation_policy.policy_rbac_inputs
            WHERE scope_key = %s AND input_revision = %s
            """,
            (scope_key, input_revision),
        ).fetchone()
        if row is None:
            return None
        return RbacInputRow(
            scope=_scope_from_columns(row),
            input_revision=int(row[4]),
            rbac_input_digest=str(row[5]),
            canonical_bytes=bytes(row[6]),
        )

    @staticmethod
    def insert_rbac_input(
        connection: psycopg.Connection[Any],
        *,
        normalized: NormalizedRbacInput,
        input_revision: int,
    ) -> None:
        scope = normalized.scope
        connection.execute(
            """
            INSERT INTO foundation_policy.policy_rbac_inputs
              (scope_type, tenant_id, caller_id, scope_key, input_revision,
               rbac_input_digest, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                scope["scope_type"],
                scope["tenant_id"],
                scope["caller_id"],
                scope["scope_key"],
                input_revision,
                normalized.digest,
                normalized.canonical_bytes,
            ),
        )

    # ---- fragments ----------------------------------------------------------
    @staticmethod
    def get_fragment(
        connection: psycopg.Connection[Any], scope_key: str, policy_revision: int
    ) -> FragmentRow | None:
        row = connection.execute(
            """
            SELECT scope_type, tenant_id, caller_id, scope_key, policy_revision,
                   rbac_input_revision, rbac_input_digest, fragment_digest, canonical_bytes
            FROM foundation_policy.policy_fragments
            WHERE scope_key = %s AND policy_revision = %s
            """,
            (scope_key, policy_revision),
        ).fetchone()
        if row is None:
            return None
        return FragmentRow(
            scope=_scope_from_columns(row),
            policy_revision=int(row[4]),
            rbac_input_revision=int(row[5]),
            rbac_input_digest=str(row[6]),
            fragment_digest=str(row[7]),
            canonical_bytes=bytes(row[8]),
        )

    @staticmethod
    def insert_fragment(
        connection: psycopg.Connection[Any],
        *,
        fragment: CompiledFragment,
        rbac_input_revision: int,
    ) -> None:
        scope = fragment.scope
        connection.execute(
            """
            INSERT INTO foundation_policy.policy_fragments
              (scope_type, tenant_id, caller_id, scope_key, policy_revision,
               rbac_input_revision, rbac_input_digest, fragment_digest, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                scope["scope_type"],
                scope["tenant_id"],
                scope["caller_id"],
                scope["scope_key"],
                fragment.policy_revision,
                rbac_input_revision,
                fragment.rbac_input_digest,
                fragment.fragment_digest,
                fragment.canonical_bytes,
            ),
        )

    # ---- revisions ----------------------------------------------------------
    @staticmethod
    def get_revision(
        connection: psycopg.Connection[Any], scope_key: str, policy_revision: int
    ) -> RevisionRow | None:
        row = connection.execute(
            """
            SELECT scope_type, tenant_id, caller_id, scope_key, policy_revision,
                   bundle_id, content_digest, rbac_input_digest, composition_digest,
                   manifest_set_digest, rbac_compiler_owner, rbac_compiler_version,
                   rbac_compiler_revision, policy_dependencies, input_windows,
                   manifest_actions, resource_attribute_types, resource_attribute_type_map,
                   available_features, provenance_proof, provenance_proof_digest,
                   max_stale_ms, effective_now, canonical_bytes
            FROM foundation_policy.policy_revisions
            WHERE scope_key = %s AND policy_revision = %s
            """,
            (scope_key, policy_revision),
        ).fetchone()
        if row is None:
            return None
        return RevisionRow(
            scope=_scope_from_columns(row),
            policy_revision=int(row[4]),
            bundle_id=str(row[5]),
            content_digest=str(row[6]),
            rbac_input_digest=str(row[7]),
            composition_digest=str(row[8]),
            manifest_set_digest=str(row[9]),
            compiler=CompilerIdentity(
                owner=str(row[10]),
                version=str(row[11]),
                revision=int(row[12]),
            ),
            policy_dependencies=list(row[13]),
            input_windows=list(row[14]),
            manifest_actions=dict(row[15]),
            resource_attribute_types=list(row[16]),
            resource_attribute_type_map=dict(row[17]),
            available_features=list(row[18]),
            provenance_proof=dict(row[19]),
            provenance_proof_digest=str(row[20]),
            max_stale_ms=int(row[21]),
            effective_now=row[22],
            canonical_bytes=bytes(row[23]),
        )

    @staticmethod
    def insert_revision(
        connection: psycopg.Connection[Any], *, compiled: CompiledBundle, effective_now: str
    ) -> None:
        scope = compiled.scope
        connection.execute(
            """
            INSERT INTO foundation_policy.policy_revisions
              (scope_type, tenant_id, caller_id, scope_key, policy_revision,
               bundle_id, content_digest, rbac_input_digest, composition_digest,
               manifest_set_digest, rbac_compiler_owner, rbac_compiler_version,
               rbac_compiler_revision, policy_dependencies, input_windows,
               manifest_actions, resource_attribute_types, resource_attribute_type_map,
               available_features, provenance_proof, provenance_proof_digest,
               not_before, valid_until, max_stale_ms, effective_now, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                scope["scope_type"],
                scope["tenant_id"],
                scope["caller_id"],
                scope["scope_key"],
                int(compiled.bundle["policy_revision"]),
                str(compiled.bundle["bundle_id"]),
                compiled.content_digest,
                compiled.rbac_input_digest,
                compiled.composition_digest,
                compiled.manifest_set_digest,
                compiled.compiler.owner,
                compiled.compiler.version,
                compiled.compiler.revision,
                Jsonb(compiled.dependencies),
                Jsonb(compiled.input_windows),
                Jsonb(compiled.manifest_actions),
                Jsonb(compiled.resource_attribute_types),
                Jsonb(compiled.resource_attribute_type_map),
                Jsonb(compiled.available_features),
                Jsonb(compiled.provenance_proof),
                compiled.provenance_proof_digest,
                parse_snapshot_time(str(compiled.bundle["not_before"])),
                parse_snapshot_time(str(compiled.bundle["valid_until"])),
                int(compiled.bundle["max_stale_ms"]),
                parse_snapshot_time(effective_now),
                compiled.canonical_bytes,
            ),
        )

    # ---- heads --------------------------------------------------------------
    @staticmethod
    def get_head(
        connection: psycopg.Connection[Any], scope_key: str, *, for_update: bool = False
    ) -> HeadRow | None:
        suffix = " FOR UPDATE" if for_update else ""
        row = connection.execute(
            """
            SELECT scope_type, tenant_id, caller_id, scope_key, head_revision,
                   policy_revision, content_digest, rbac_compiler_owner,
                   rbac_compiler_version, rbac_compiler_revision, composition_digest,
                   policy_dependencies, revocation_cursor, updated_at, head_digest,
                   head_signatures, canonical_bytes
            FROM foundation_policy.policy_heads
            WHERE scope_key = %s
            """
            + suffix,
            (scope_key,),
        ).fetchone()
        if row is None:
            return None
        scope = _scope_from_columns(row)
        canonical_bytes = bytes(row[16])
        document = _canonical_document(canonical_bytes, "persisted PolicyHead")
        if (
            document.get("scope") != scope
            or document.get("head_revision") != str(int(row[4]))
            or document.get("policy_revision") != str(int(row[5]))
            or document.get("content_digest") != str(row[6])
            or document.get("rbac_compiler_owner") != str(row[7])
            or document.get("rbac_compiler_version") != str(row[8])
            or document.get("rbac_compiler_revision") != str(int(row[9]))
            or document.get("composition_digest") != str(row[10])
            or canonicalize(document.get("policy_dependencies")) != canonicalize(list(row[11]))
            or document.get("revocation_cursor") != str(row[12])
            or not _same_instant(str(document.get("updated_at")), row[13])
            or document.get("head_digest") != str(row[14])
            or canonicalize(document.get("head_signatures")) != canonicalize(list(row[15]))
        ):
            raise PolicyError("integrity_error", "persisted PolicyHead columns disagree with canonical bytes")
        return HeadRow(scope=scope, document=document, canonical_bytes=canonical_bytes)

    @staticmethod
    def insert_head(
        connection: psycopg.Connection[Any],
        *,
        scope: Mapping[str, Any],
        document: Mapping[str, Any],
        canonical_bytes: bytes,
    ) -> None:
        connection.execute(
            """
            INSERT INTO foundation_policy.policy_heads
              (scope_type, tenant_id, caller_id, scope_key, head_revision,
               policy_revision, content_digest, rbac_compiler_owner,
               rbac_compiler_version, rbac_compiler_revision, composition_digest,
               policy_dependencies, revocation_cursor, updated_at, head_digest,
               head_signatures, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                scope["scope_type"],
                scope["tenant_id"],
                scope["caller_id"],
                scope["scope_key"],
                parse_revision(document["head_revision"], "head_revision", minimum=1),
                parse_revision(document["policy_revision"], "policy_revision"),
                document["content_digest"],
                document["rbac_compiler_owner"],
                document["rbac_compiler_version"],
                parse_revision(document["rbac_compiler_revision"], "rbac_compiler_revision", minimum=1),
                document["composition_digest"],
                Jsonb(document["policy_dependencies"]),
                document["revocation_cursor"],
                parse_snapshot_time(document["updated_at"]),
                document["head_digest"],
                Jsonb(document["head_signatures"]),
                canonical_bytes,
            ),
        )

    @staticmethod
    def update_head_cas(
        connection: psycopg.Connection[Any],
        *,
        scope: Mapping[str, Any],
        expected_head_revision: int,
        document: Mapping[str, Any],
        canonical_bytes: bytes,
    ) -> None:
        updated = connection.execute(
            """
            UPDATE foundation_policy.policy_heads
            SET head_revision = %s,
                policy_revision = %s,
                content_digest = %s,
                rbac_compiler_owner = %s,
                rbac_compiler_version = %s,
                rbac_compiler_revision = %s,
                composition_digest = %s,
                policy_dependencies = %s,
                revocation_cursor = %s,
                updated_at = %s,
                head_digest = %s,
                head_signatures = %s,
                canonical_bytes = %s
            WHERE scope_key = %s AND head_revision = %s
            """,
            (
                parse_revision(document["head_revision"], "head_revision", minimum=1),
                parse_revision(document["policy_revision"], "policy_revision"),
                document["content_digest"],
                document["rbac_compiler_owner"],
                document["rbac_compiler_version"],
                parse_revision(document["rbac_compiler_revision"], "rbac_compiler_revision", minimum=1),
                document["composition_digest"],
                Jsonb(document["policy_dependencies"]),
                document["revocation_cursor"],
                parse_snapshot_time(document["updated_at"]),
                document["head_digest"],
                Jsonb(document["head_signatures"]),
                canonical_bytes,
                scope["scope_key"],
                expected_head_revision,
            ),
        )
        if updated.rowcount != 1:
            raise PolicyError("revision_conflict", "policy head compare-and-swap lost")

    # ---- recovery checkpoints ----------------------------------------------
    @staticmethod
    def latest_checkpoint(
        connection: psycopg.Connection[Any], scope_key: str
    ) -> CheckpointRow | None:
        rows = PolicyRepository.list_checkpoints(connection, scope_key)
        return rows[-1] if rows else None

    @staticmethod
    def list_checkpoints(
        connection: psycopg.Connection[Any], scope_key: str
    ) -> list[CheckpointRow]:
        rows = connection.execute(
            """
            SELECT scope_type, tenant_id, caller_id, scope_key, checkpoint_revision,
                   policy_head_revision, policy_revision, content_digest,
                   rbac_compiler_owner, rbac_compiler_version, rbac_compiler_revision,
                   composition_digest, policy_dependencies, revocation_cursor,
                   created_at, checkpoint_digest, signatures, canonical_bytes
            FROM foundation_policy.policy_recovery_checkpoints
            WHERE scope_key = %s
            ORDER BY checkpoint_revision
            """,
            (scope_key,),
        ).fetchall()
        checkpoints: list[CheckpointRow] = []
        for row in rows:
            scope = _scope_from_columns(row)
            canonical_bytes = bytes(row[17])
            document = _canonical_document(canonical_bytes, "persisted policy recovery checkpoint")
            if (
                document.get("scope") != scope
                or document.get("checkpoint_revision") != str(int(row[4]))
                or document.get("policy_head_revision") != str(int(row[5]))
                or document.get("policy_revision") != str(int(row[6]))
                or document.get("content_digest") != str(row[7])
                or document.get("rbac_compiler_owner") != str(row[8])
                or document.get("rbac_compiler_version") != str(row[9])
                or document.get("rbac_compiler_revision") != str(int(row[10]))
                or document.get("composition_digest") != str(row[11])
                or canonicalize(document.get("policy_dependencies")) != canonicalize(list(row[12]))
                or document.get("revocation_cursor") != str(row[13])
                or not _same_instant(str(document.get("created_at")), row[14])
                or document.get("digest") != str(row[15])
                or canonicalize(document.get("signatures")) != canonicalize(list(row[16]))
            ):
                raise PolicyError(
                    "integrity_error",
                    "persisted policy recovery checkpoint columns disagree with canonical bytes",
                )
            checkpoints.append(
                CheckpointRow(
                    scope=scope,
                    checkpoint_revision=int(row[4]),
                    document=document,
                    canonical_bytes=canonical_bytes,
                )
            )
        return checkpoints

    @staticmethod
    def insert_checkpoint(
        connection: psycopg.Connection[Any],
        *,
        scope: Mapping[str, Any],
        document: Mapping[str, Any],
        canonical_bytes: bytes,
    ) -> None:
        connection.execute(
            """
            INSERT INTO foundation_policy.policy_recovery_checkpoints
              (scope_type, tenant_id, caller_id, scope_key, checkpoint_revision,
               policy_head_revision, policy_revision, content_digest,
               rbac_compiler_owner, rbac_compiler_version, rbac_compiler_revision,
               composition_digest, policy_dependencies, revocation_cursor,
               created_at, checkpoint_digest, signatures, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                scope["scope_type"],
                scope["tenant_id"],
                scope["caller_id"],
                scope["scope_key"],
                parse_revision(document["checkpoint_revision"], "checkpoint_revision", minimum=1),
                parse_revision(document["policy_head_revision"], "policy_head_revision", minimum=1),
                parse_revision(document["policy_revision"], "policy_revision"),
                document["content_digest"],
                document["rbac_compiler_owner"],
                document["rbac_compiler_version"],
                parse_revision(document["rbac_compiler_revision"], "rbac_compiler_revision", minimum=1),
                document["composition_digest"],
                Jsonb(document["policy_dependencies"]),
                document["revocation_cursor"],
                parse_snapshot_time(document["created_at"]),
                document["digest"],
                Jsonb(document["signatures"]),
                canonical_bytes,
            ),
        )

    # ---- trust material -----------------------------------------------------
    @staticmethod
    def load_trust_bundle(
        connection: psycopg.Connection[Any],
        *,
        trust_domain: str,
        scope: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        candidates: list[tuple[str, str]] = []
        if scope.get("scope_type") in {"TENANT", "CALLER"}:
            candidates.append(("TENANT", str(scope["tenant_id"])))
        candidates.append(("GLOBAL", ""))
        for trust_scope, scope_key in candidates:
            row = connection.execute(
                """
                SELECT b.canonical_bytes
                FROM foundation_trust.trust_heads h
                JOIN foundation_trust.trust_bundles b
                  ON b.trust_domain = h.trust_domain
                 AND b.trust_scope = h.trust_scope
                 AND b.scope_key = h.scope_key
                 AND b.trust_revision = h.trust_revision
                 AND b.content_digest = h.content_digest
                WHERE h.trust_domain = %s AND h.trust_scope = %s AND h.scope_key = %s
                """,
                (trust_domain, trust_scope, scope_key),
            ).fetchone()
            if row is None:
                continue
            raw = bytes(row[0])
            try:
                document = parse_json(raw)
            except ContractError:
                raise PolicyError("integrity_error", "persisted TrustBundle is not canonical UTF-8 JSON") from None
            if not isinstance(document, dict):
                raise PolicyError("integrity_error", "persisted TrustBundle must be an object")
            try:
                if canonicalize(document) != raw:
                    raise PolicyError("integrity_error", "persisted TrustBundle bytes are not canonical JCS")
            except ContractError:
                raise PolicyError("integrity_error", "persisted TrustBundle cannot be canonicalized") from None
            return document
        return None
