from __future__ import annotations

import copy
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Mapping, Sequence

import psycopg

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core.policy.compiler import (
    ParsedCompileSpec,
    ResolvedInput,
    build_policy_head,
    build_recovery_checkpoint,
    checkpoint_digest,
    compile_bundle,
    normalize_rbac_input,
    parse_compile_spec,
    rebuild_and_validate_provenance,
    validate_bundle_document,
    validate_fragment_document,
    validate_head_transition,
    validate_provenance_context,
    validate_scope,
    validate_type_map,
    verify_head_document,
)
from foundation_core.policy.config import PolicyConfig
from foundation_core.policy.errors import PolicyError, mapped_contract_error
from foundation_core.policy.models import (
    CheckpointRow,
    CompiledBundle,
    CompilerIdentity,
    HeadRecord,
    HeadRow,
    PublishOutcome,
    RbacInputOutcome,
    RecoveryVerification,
    RevisionRow,
    format_utc_ms,
    parse_revision,
    same_scope,
)
from foundation_core.policy.repository import PolicyRepository
from foundation_core.policy.signing import (
    FilePolicyAttestationSigner,
    FilePolicyContentSigner,
    verify_checkpoint_signatures,
    verify_policy_bundle_signatures,
    verify_policy_head_signatures,
)


def _invalid(message: str) -> PolicyError:
    return PolicyError("invalid_request", message)


def _integrity(message: str) -> PolicyError:
    return PolicyError("integrity_error", message)


def _aware_now(value: datetime | None) -> datetime:
    now = datetime.now(timezone.utc) if value is None else value
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise _invalid("effective_now must be a timezone-aware datetime")
    return now


def _parse_now(value: Any) -> datetime:
    try:
        return parse_snapshot_time(value, "effective_now")
    except ContractError as error:
        raise mapped_contract_error(error, "effective_now") from None


def _decode_canonical(raw: bytes, label: str) -> dict[str, Any]:
    try:
        document = parse_json(raw)
    except ContractError:
        raise _integrity(f"{label} is not canonical UTF-8 JSON") from None
    if not isinstance(document, dict):
        raise _integrity(f"{label} must be a JSON object")
    try:
        if canonicalize(document) != raw:
            raise _integrity(f"{label} bytes are not canonical JCS")
    except ContractError:
        raise _integrity(f"{label} cannot be canonicalized") from None
    return document


def validate_provenance_value(
    context: Any,
    *,
    trust_bundle: Mapping[str, Any],
    effective_now: datetime | None = None,
) -> dict[str, Any]:
    result = validate_provenance_context(context)
    bundle = context.get("bundle") if isinstance(context, Mapping) else None
    if not isinstance(bundle, Mapping):
        raise _integrity("provenance validation context lacks a PolicyBundle")
    now = _aware_now(effective_now)
    verified_kid = verify_policy_bundle_signatures(
        bundle,
        trust_bundle=trust_bundle,
        effective_now=now,
    )
    proof = result["provenance_proof"]
    for field in ("scope", "policy_revision", "composition_digest"):
        if canonicalize(proof[field]) != canonicalize(bundle[field]):
            raise _integrity(f"policy provenance proof {field} differs from the bundle")
    if (
        proof.get("rbac_inputs_digest") != bundle["rbac_input_digest"]
        or proof.get("manifest_set_digest") != bundle["manifest_set_digest"]
    ):
        raise _integrity("policy provenance proof digests differ from the bundle")
    return {
        "status": "ok",
        "operation": "provenance validate",
        "scope_key": bundle["scope"]["scope_key"],
        "content_digest": bundle["content_digest"],
        "provenance_proof": proof,
        "provenance_proof_digest": result["provenance_proof_digest"],
        "verified_kid": verified_kid,
    }


class PolicyService:
    """Internal Foundation Policy compiler, publication and recovery service."""

    def __init__(self, config: PolicyConfig, *, catalog_path: Any = None) -> None:
        if not isinstance(config, PolicyConfig):
            raise PolicyError("configuration_error", "PolicyService requires a PolicyConfig")
        self._config = config
        self._profile = config.profile
        self._catalog_path = catalog_path
        self._repository = PolicyRepository(config.db)
        if config.profile == "isolated-local":
            assert config.content_signer_key_file is not None
            assert config.content_signer_kid is not None
            assert config.attestation_signer_key_file is not None
            assert config.attestation_signer_kid is not None
            self._content_signer: FilePolicyContentSigner | None = FilePolicyContentSigner(
                config.content_signer_key_file,
                kid=config.content_signer_kid,
                profile=config.profile,
            )
            self._attestation_signer: FilePolicyAttestationSigner | None = FilePolicyAttestationSigner(
                config.attestation_signer_key_file,
                kid=config.attestation_signer_kid,
                profile=config.profile,
            )
        else:
            self._content_signer = None
            self._attestation_signer = None

    @property
    def profile(self) -> str:
        return self._profile

    @property
    def config(self) -> PolicyConfig:
        return self._config

    def _require_content_signer(self) -> FilePolicyContentSigner:
        if self._profile != "isolated-local" or self._content_signer is None:
            raise PolicyError(
                "configuration_error",
                "production policy signing is fail-closed: no KMS/HSM adapter is implemented",
            )
        return self._content_signer

    def _require_attestation_signer(self) -> FilePolicyAttestationSigner:
        if self._profile != "isolated-local" or self._attestation_signer is None:
            raise PolicyError(
                "configuration_error",
                "production policy signing is fail-closed: no KMS/HSM adapter is implemented",
            )
        return self._attestation_signer

    @contextmanager
    def _transaction(
        self, *, application_name: str, readonly: bool = False
    ) -> Iterator[psycopg.Connection[Any]]:
        try:
            with self._repository.connect(application_name=application_name) as connection:
                with connection.transaction():
                    if readonly:
                        connection.execute("SET TRANSACTION READ ONLY")
                    else:
                        connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    yield connection
        except PolicyError:
            raise
        except ContractError as error:
            raise mapped_contract_error(error, "policy database transaction") from None
        except psycopg.Error as error:
            sqlstate = error.sqlstate or "unknown"
            if sqlstate in {"23505", "23503", "23514", "55000", "42501", "22023"}:
                raise PolicyError(
                    "integrity_error",
                    f"PostgreSQL policy invariant failed (SQLSTATE {sqlstate})",
                ) from None
            raise PolicyError(
                "database_error",
                f"PostgreSQL policy operation failed (SQLSTATE {sqlstate})",
            ) from None

    def _load_trust_bundle(
        self, connection: psycopg.Connection[Any], scope: Mapping[str, Any]
    ) -> dict[str, Any]:
        document = self._repository.load_trust_bundle(
            connection,
            trust_domain=self._config.trust_domain,
            scope=scope,
        )
        if document is None:
            raise PolicyError(
                "configuration_error",
                "a current TrustBundle is unavailable for the requested policy scope",
            )
        return document

    def _ensure_compiler(
        self, connection: psycopg.Connection[Any], identity: CompilerIdentity
    ) -> None:
        self._repository.lock_compiler(connection, identity)
        existing = self._repository.get_compiler_revision(connection, identity)
        if existing is None:
            self._repository.insert_compiler_revision(connection, identity)
            return
        digest, canonical_bytes = existing
        if digest != identity.definition_digest() or canonical_bytes != identity.definition_bytes():
            raise _integrity("persisted rbac_compiler_revision definition differs from the configured compiler")

    def _normalized_input_from_row(
        self,
        row: Mapping[str, Any] | Any,
        *,
        type_map: Mapping[str, str],
        expected_scope: Mapping[str, Any],
    ) -> Any:
        if not same_scope(row.scope, expected_scope):
            raise _integrity("persisted RBAC input scope differs from the requested scope")
        document = _decode_canonical(row.canonical_bytes, "persisted RBAC input")
        if set(document) != {"scope", "role_definitions", "role_bindings"}:
            raise _integrity("persisted RBAC input is not the closed normalized object")
        if not same_scope(document["scope"], row.scope):
            raise _integrity("persisted RBAC input document scope differs from its row")
        renormalized = normalize_rbac_input(
            scope=row.scope,
            role_definitions=document["role_definitions"],
            role_bindings=document["role_bindings"],
            resource_attribute_type_map=type_map,
        )
        if (
            renormalized.canonical_bytes != row.canonical_bytes
            or renormalized.digest != row.rbac_input_digest
        ):
            raise _integrity("persisted RBAC input failed frozen revalidation")
        return renormalized

    def _prepare_inputs(
        self,
        connection: psycopg.Connection[Any],
        parsed: ParsedCompileSpec,
        *,
        persist_inline: bool,
    ) -> list[ResolvedInput]:
        resolved: list[ResolvedInput] = []
        for spec_input in parsed.inputs:
            scope_key = str(spec_input.scope["scope_key"])
            if spec_input.rbac_input_inline is not None:
                rbac = normalize_rbac_input(
                    scope=spec_input.scope,
                    role_definitions=spec_input.rbac_input_inline["role_definitions"],
                    role_bindings=spec_input.rbac_input_inline["role_bindings"],
                    resource_attribute_type_map=parsed.resource_attribute_type_map,
                )
                revision: int | None = None
                if persist_inline:
                    latest = self._repository.latest_rbac_input(connection, scope_key)
                    if latest is not None and not same_scope(latest.scope, spec_input.scope):
                        raise _integrity("persisted RBAC input scope differs from its compile input")
                    if (
                        latest is not None
                        and latest.canonical_bytes == rbac.canonical_bytes
                        and latest.rbac_input_digest == rbac.digest
                    ):
                        revision = latest.input_revision
                    else:
                        revision = 1 if latest is None else latest.input_revision + 1
                        self._repository.insert_rbac_input(
                            connection, normalized=rbac, input_revision=revision
                        )
                else:
                    latest = self._repository.latest_rbac_input(connection, scope_key)
                    if (
                        latest is not None
                        and latest.canonical_bytes == rbac.canonical_bytes
                        and latest.rbac_input_digest == rbac.digest
                    ):
                        revision = latest.input_revision
                resolved.append(
                    ResolvedInput(
                        scope=spec_input.scope,
                        policy_revision=spec_input.policy_revision,
                        rbac_input=rbac,
                        rbac_input_revision=revision,
                        input_window=spec_input.input_window,
                        effective_actions=spec_input.effective_actions,
                        direct_rules=spec_input.direct_rules,
                    )
                )
                continue
            assert spec_input.rbac_input_revision is not None
            row = self._repository.get_rbac_input(
                connection, scope_key, spec_input.rbac_input_revision
            )
            if row is None:
                raise _integrity("referenced RBAC input revision is absent")
            rbac = self._normalized_input_from_row(
                row,
                type_map=parsed.resource_attribute_type_map,
                expected_scope=spec_input.scope,
            )
            resolved.append(
                ResolvedInput(
                    scope=spec_input.scope,
                    policy_revision=spec_input.policy_revision,
                    rbac_input=rbac,
                    rbac_input_revision=spec_input.rbac_input_revision,
                    input_window=spec_input.input_window,
                    effective_actions=spec_input.effective_actions,
                    direct_rules=spec_input.direct_rules,
                )
            )
        return resolved

    # ---- RBAC inputs --------------------------------------------------------
    def put_rbac_input(
        self,
        spec: Any,
        *,
        expected_input_revision: int | None = None,
    ) -> RbacInputOutcome:
        if not isinstance(spec, Mapping):
            raise _invalid("RBAC input request must be an object")
        if set(spec) != {"scope", "role_definitions", "role_bindings", "resource_attribute_type_map"}:
            raise _invalid(
                "RBAC input request must contain exactly scope, role_definitions, role_bindings and resource_attribute_type_map"
            )
        type_map = validate_type_map(spec["resource_attribute_type_map"])
        rbac = normalize_rbac_input(
            scope=spec["scope"],
            role_definitions=spec["role_definitions"],
            role_bindings=spec["role_bindings"],
            resource_attribute_type_map=type_map,
        )
        expected = (
            None
            if expected_input_revision is None
            else parse_revision(expected_input_revision, "expected_input_revision")
        )
        scope = rbac.scope
        scope_key = str(scope["scope_key"])
        with self._transaction(application_name="foundation-policy-rbac") as connection:
            self._repository.set_scope(connection, scope)
            self._repository.lock_scope(connection, scope_key)
            latest = self._repository.latest_rbac_input(connection, scope_key)
            if latest is not None and not same_scope(latest.scope, scope):
                raise _integrity("persisted RBAC input scope differs from the requested scope")
            current = 0 if latest is None else latest.input_revision
            if expected is not None and expected != current:
                raise PolicyError(
                    "revision_conflict",
                    "expected_input_revision does not match the current RBAC input revision",
                )
            if (
                latest is not None
                and latest.canonical_bytes == rbac.canonical_bytes
                and latest.rbac_input_digest == rbac.digest
            ):
                return RbacInputOutcome(
                    scope_key=scope_key,
                    input_revision=latest.input_revision,
                    rbac_input_digest=rbac.digest,
                    replayed=True,
                )
            revision = current + 1
            self._repository.insert_rbac_input(
                connection, normalized=rbac, input_revision=revision
            )
            return RbacInputOutcome(
                scope_key=scope_key,
                input_revision=revision,
                rbac_input_digest=rbac.digest,
                replayed=False,
            )

    # ---- compile ------------------------------------------------------------
    def compile(self, spec: Any) -> CompiledBundle:
        content_signer = self._require_content_signer()
        parsed = parse_compile_spec(
            spec,
            compiler=self._config.compiler,
            limits=self._config.limits,
        )
        with self._transaction(application_name="foundation-policy-compile", readonly=True) as connection:
            self._repository.set_scope(connection, parsed.target_scope)
            trust_bundle = self._load_trust_bundle(connection, parsed.target_scope)
            resolved = self._prepare_inputs(connection, parsed, persist_inline=False)
            return compile_bundle(
                parsed,
                resolved,
                trust_bundle=trust_bundle,
                content_signers=[content_signer],
            )

    # ---- publish ------------------------------------------------------------
    def _validate_stored_revision(
        self, revision: RevisionRow, *, trust_bundle: Mapping[str, Any], effective_now_dt: datetime
    ) -> tuple[dict[str, Any], str]:
        bundle = _decode_canonical(revision.canonical_bytes, "persisted PolicyBundle")
        normalized, digest = validate_bundle_document(bundle)
        if (
            digest != revision.content_digest
            or bundle.get("content_digest") != revision.content_digest
            or canonicalize(normalized) != canonicalize(bundle)
        ):
            raise _integrity("persisted PolicyBundle failed frozen self-validation")
        if (
            revision.bundle_id != bundle.get("bundle_id")
            or revision.rbac_input_digest != bundle.get("rbac_input_digest")
            or revision.composition_digest != bundle.get("composition_digest")
            or revision.manifest_set_digest != bundle.get("manifest_set_digest")
            or revision.compiler.owner != bundle.get("rbac_compiler_owner")
            or revision.compiler.version != bundle.get("rbac_compiler_version")
            or str(revision.compiler.revision) != bundle.get("rbac_compiler_revision")
        ):
            raise _integrity("persisted policy revision columns disagree with its PolicyBundle")
        if canonicalize(revision.policy_dependencies) != canonicalize(bundle.get("policy_dependencies")):
            raise _integrity("persisted policy revision dependencies disagree with its PolicyBundle")
        if revision.max_stale_ms != bundle.get("max_stale_ms"):
            raise _integrity("persisted policy revision max_stale_ms disagrees with its PolicyBundle")
        verified_kid = verify_policy_bundle_signatures(
            bundle,
            trust_bundle=trust_bundle,
            effective_now=effective_now_dt,
        )
        return bundle, verified_kid

    @staticmethod
    def _verify_checkpoint_document(document: Mapping[str, Any]) -> None:
        if checkpoint_digest(document) != document.get("digest"):
            raise _integrity("recovery checkpoint digest does not match its preimage")

    def publish(
        self,
        spec: Any,
        *,
        expected_head_revision: int | None = None,
    ) -> PublishOutcome:
        content_signer = self._require_content_signer()
        attestation_signer = self._require_attestation_signer()
        parsed = parse_compile_spec(
            spec,
            compiler=self._config.compiler,
            limits=self._config.limits,
        )
        expected = (
            None
            if expected_head_revision is None
            else parse_revision(expected_head_revision, "expected_head_revision")
        )
        effective_now_dt = _parse_now(parsed.effective_now)
        scope = parsed.target_scope
        scope_key = str(scope["scope_key"])
        with self._transaction(application_name="foundation-policy-publish") as connection:
            self._repository.set_scope(connection, scope)
            self._repository.lock_scope(connection, scope_key)
            trust_bundle = self._load_trust_bundle(connection, scope)
            resolved = self._prepare_inputs(connection, parsed, persist_inline=True)
            compiled = compile_bundle(
                parsed,
                resolved,
                trust_bundle=trust_bundle,
                content_signers=[content_signer],
            )
            head_row: HeadRow | None = self._repository.get_head(connection, scope_key, for_update=True)
            checkpoints = self._repository.list_checkpoints(connection, scope_key)
            latest_checkpoint: CheckpointRow | None = checkpoints[-1] if checkpoints else None
            if head_row is None:
                if checkpoints:
                    raise _integrity("recovery checkpoints exist without a policy head")
                previous_document: dict[str, Any] | None = None
                current_head_revision = 0
                current_policy_revision: int | None = None
                revocation_cursor = f"rev:{scope_key}:0"
            else:
                previous_document = head_row.document
                current_head_revision = int(previous_document["head_revision"])
                current_policy_revision = int(previous_document["policy_revision"])
                revocation_cursor = str(previous_document["revocation_cursor"])
                if latest_checkpoint is None:
                    raise _integrity("a policy head exists without a recovery checkpoint")
                if int(latest_checkpoint.document["policy_head_revision"]) != current_head_revision:
                    raise _integrity("latest recovery checkpoint does not bind the current policy head")
                if int(latest_checkpoint.document["policy_revision"]) != current_policy_revision:
                    raise _integrity("latest recovery checkpoint policy_revision differs from the current head")
            policy_revision = parsed.policy_revision
            if previous_document is not None and current_policy_revision is not None:
                if policy_revision < current_policy_revision:
                    raise PolicyError(
                        "revision_conflict",
                        "policy_revision is below the current policy head",
                    )
                if policy_revision == current_policy_revision:
                    if compiled.content_digest != previous_document["content_digest"]:
                        raise PolicyError(
                            "revision_conflict",
                            "content_digest changed at the same policy_revision",
                        )
                    stored = self._repository.get_revision(connection, scope_key, policy_revision)
                    if stored is None:
                        raise _integrity("policy head references an absent policy revision")
                    if stored.canonical_bytes != compiled.canonical_bytes:
                        raise PolicyError(
                            "revision_conflict",
                            "same policy_revision and content_digest have different canonical bytes",
                        )
                    stored_bundle, stored_kid = self._validate_stored_revision(
                        stored,
                        trust_bundle=trust_bundle,
                        effective_now_dt=effective_now_dt,
                    )
                    head_kid = verify_head_document(
                        previous_document,
                        trust_bundle=trust_bundle,
                        effective_now_dt=effective_now_dt,
                    )
                    validate_head_transition(
                        head=previous_document,
                        bundle=stored_bundle,
                        checkpoint=latest_checkpoint.document,
                    )
                    self._verify_checkpoint_document(latest_checkpoint.document)
                    verify_checkpoint_signatures(
                        latest_checkpoint.document,
                        trust_bundle=trust_bundle,
                        effective_now=effective_now_dt,
                    )
                    return PublishOutcome(
                        scope_key=scope_key,
                        head_revision=current_head_revision,
                        policy_revision=policy_revision,
                        content_digest=compiled.content_digest,
                        head_digest=str(previous_document["head_digest"]),
                        verified_content_kid=stored_kid,
                        verified_head_kid=head_kid,
                        checkpoint_revision=latest_checkpoint.checkpoint_revision,
                        head_changed=False,
                        replayed=True,
                    )
                if policy_revision != current_policy_revision + 1:
                    raise PolicyError(
                        "revision_conflict",
                        "policy_revision must advance by exactly one",
                    )
                new_head_revision = current_head_revision + 1
            else:
                if policy_revision != 1:
                    raise PolicyError(
                        "revision_conflict",
                        "first policy publication must use policy_revision 1",
                    )
                new_head_revision = 1
            if expected is not None and expected != current_head_revision:
                raise PolicyError(
                    "revision_conflict",
                    "expected head revision does not match the current policy head",
                )
            self._ensure_compiler(connection, parsed.compiler)
            head_document = build_policy_head(
                scope=scope,
                head_revision=new_head_revision,
                policy_revision=policy_revision,
                content_digest=compiled.content_digest,
                compiler=parsed.compiler,
                composition_digest=compiled.composition_digest,
                policy_dependencies=compiled.dependencies,
                revocation_cursor=revocation_cursor,
                updated_at=parsed.effective_now,
                trust_bundle=trust_bundle,
                signers=[attestation_signer],
                effective_now_dt=effective_now_dt,
            )
            validate_head_transition(
                head=head_document,
                bundle=compiled.bundle,
                previous=previous_document,
            )
            checkpoint_revision = (
                0
                if latest_checkpoint is None
                else int(latest_checkpoint.document["checkpoint_revision"])
            ) + 1
            checkpoint_document = build_recovery_checkpoint(
                scope=scope,
                checkpoint_revision=checkpoint_revision,
                head=head_document,
                trust_bundle=trust_bundle,
                signers=[content_signer],
                effective_now_dt=effective_now_dt,
            )
            validate_head_transition(
                head=head_document,
                bundle=compiled.bundle,
                previous=previous_document,
                checkpoint=checkpoint_document,
            )
            verified_head_kid = verify_policy_head_signatures(
                head_document,
                trust_bundle=trust_bundle,
                effective_now=effective_now_dt,
            )
            verified_checkpoint_kid = verify_checkpoint_signatures(
                checkpoint_document,
                trust_bundle=trust_bundle,
                effective_now=effective_now_dt,
            )
            for fragment, resolved_input in zip(compiled.fragments, resolved):
                existing_fragment = self._repository.get_fragment(
                    connection,
                    str(fragment.scope["scope_key"]),
                    fragment.policy_revision,
                )
                if existing_fragment is not None:
                    if (
                        existing_fragment.fragment_digest != fragment.fragment_digest
                        or existing_fragment.rbac_input_digest != fragment.rbac_input_digest
                        or existing_fragment.canonical_bytes != fragment.canonical_bytes
                    ):
                        raise PolicyError(
                            "revision_conflict",
                            "persisted policy fragment differs for the same scope and policy_revision",
                        )
                else:
                    if resolved_input.rbac_input_revision is None:
                        raise _integrity("resolved RBAC input revision is absent during fragment persistence")
                    self._repository.insert_fragment(
                        connection,
                        fragment=fragment,
                        rbac_input_revision=resolved_input.rbac_input_revision,
                    )
            existing_revision = self._repository.get_revision(connection, scope_key, policy_revision)
            if existing_revision is not None:
                raise PolicyError(
                    "revision_conflict",
                    "policy_revision already exists for a different publication",
                )
            self._repository.insert_revision(
                connection, compiled=compiled, effective_now=parsed.effective_now
            )
            checkpoint_canonical = canonicalize(checkpoint_document)
            self._repository.insert_checkpoint(
                connection,
                scope=scope,
                document=checkpoint_document,
                canonical_bytes=checkpoint_canonical,
            )
            head_canonical = canonicalize(head_document)
            if previous_document is None:
                self._repository.insert_head(
                    connection,
                    scope=scope,
                    document=head_document,
                    canonical_bytes=head_canonical,
                )
            else:
                self._repository.update_head_cas(
                    connection,
                    scope=scope,
                    expected_head_revision=current_head_revision,
                    document=head_document,
                    canonical_bytes=head_canonical,
                )
            return PublishOutcome(
                scope_key=scope_key,
                head_revision=new_head_revision,
                policy_revision=policy_revision,
                content_digest=compiled.content_digest,
                head_digest=str(head_document["head_digest"]),
                verified_content_kid=compiled.verified_kid,
                verified_head_kid=verified_head_kid,
                checkpoint_revision=checkpoint_revision,
                head_changed=True,
                replayed=False,
            )

    # ---- readback & recovery ------------------------------------------------
    def get_head(
        self, scope: Any, *, effective_now: datetime | None = None
    ) -> HeadRecord | None:
        valid_scope = validate_scope(scope)
        now = _aware_now(effective_now)
        scope_key = str(valid_scope["scope_key"])
        with self._transaction(application_name="foundation-policy-head", readonly=True) as connection:
            self._repository.set_scope(connection, valid_scope)
            head_row = self._repository.get_head(connection, scope_key)
            if head_row is None:
                return None
            trust_bundle = self._load_trust_bundle(connection, valid_scope)
            verified_kid = verify_head_document(
                head_row.document,
                trust_bundle=trust_bundle,
                effective_now_dt=now,
            )
            revision = self._repository.get_revision(
                connection, scope_key, int(head_row.document["policy_revision"])
            )
            if revision is None:
                raise _integrity("policy head references an absent policy revision")
            stored_bundle, _ = self._validate_stored_revision(
                revision,
                trust_bundle=trust_bundle,
                effective_now_dt=now,
            )
            validate_head_transition(head=head_row.document, bundle=stored_bundle)
            return HeadRecord(
                scope=valid_scope,
                document=head_row.document,
                canonical_bytes=head_row.canonical_bytes,
                verified_kid=verified_kid,
            )

    def verify_recovery(
        self, scope: Any, *, effective_now: datetime | None = None
    ) -> RecoveryVerification:
        valid_scope = validate_scope(scope)
        now = _aware_now(effective_now)
        scope_key = str(valid_scope["scope_key"])
        with self._transaction(application_name="foundation-policy-recovery", readonly=True) as connection:
            self._repository.set_scope(connection, valid_scope)
            head_row = self._repository.get_head(connection, scope_key)
            if head_row is None:
                raise _integrity("policy head is absent during recovery verification")
            head = head_row.document
            trust_bundle = self._load_trust_bundle(connection, valid_scope)
            verified_head_kid = verify_head_document(
                head,
                trust_bundle=trust_bundle,
                effective_now_dt=now,
            )
            checkpoints = self._repository.list_checkpoints(connection, scope_key)
            if not checkpoints:
                raise _integrity("recovery checkpoints are absent during recovery verification")
            previous_checkpoint: dict[str, Any] | None = None
            verified_checkpoint_kid = ""
            for checkpoint_row in checkpoints:
                document = checkpoint_row.document
                self._verify_checkpoint_document(document)
                verified_checkpoint_kid = verify_checkpoint_signatures(
                    document,
                    trust_bundle=trust_bundle,
                    effective_now=now,
                )
                if not same_scope(document["scope"], valid_scope):
                    raise _integrity("recovery checkpoint scope differs from the requested scope")
                if previous_checkpoint is None:
                    if int(document["checkpoint_revision"]) != 1:
                        raise _integrity("first recovery checkpoint must use checkpoint_revision 1")
                    if int(document["policy_head_revision"]) != 1:
                        raise _integrity("first recovery checkpoint must bind head_revision 1")
                else:
                    if int(document["checkpoint_revision"]) != int(previous_checkpoint["checkpoint_revision"]) + 1:
                        raise _integrity("recovery checkpoint revisions are not contiguous")
                    if int(document["policy_head_revision"]) != int(previous_checkpoint["policy_head_revision"]) + 1:
                        raise _integrity("recovery checkpoint head revisions are not contiguous")
                    if int(document["policy_revision"]) < int(previous_checkpoint["policy_revision"]):
                        raise _integrity("recovery checkpoint policy_revision regressed")
                    if int(document["policy_revision"]) == int(previous_checkpoint["policy_revision"]):
                        if (
                            document["content_digest"] != previous_checkpoint["content_digest"]
                            or document["composition_digest"] != previous_checkpoint["composition_digest"]
                            or int(document["rbac_compiler_revision"]) != int(previous_checkpoint["rbac_compiler_revision"])
                            or canonicalize(document["policy_dependencies"])
                            != canonicalize(previous_checkpoint["policy_dependencies"])
                        ):
                            raise _integrity("tombstone recovery checkpoint changed content or compiler fields")
                    elif int(document["policy_revision"]) != int(previous_checkpoint["policy_revision"]) + 1:
                        raise _integrity("recovery checkpoint policy_revision must advance by one")
                    if int(document["rbac_compiler_revision"]) < int(previous_checkpoint["rbac_compiler_revision"]):
                        raise _integrity("recovery checkpoint rbac_compiler_revision regressed")
                    if document["created_at"] < previous_checkpoint["created_at"]:
                        raise _integrity("recovery checkpoint created_at regressed")
                previous_checkpoint = document
            latest_checkpoint = checkpoints[-1]
            latest_document = latest_checkpoint.document
            if int(latest_document["policy_head_revision"]) != int(head["head_revision"]):
                raise _integrity("latest recovery checkpoint does not bind the current policy head")
            if (
                latest_document["policy_revision"] != head["policy_revision"]
                or latest_document["content_digest"] != head["content_digest"]
                or latest_document["rbac_compiler_owner"] != head["rbac_compiler_owner"]
                or latest_document["rbac_compiler_version"] != head["rbac_compiler_version"]
                or latest_document["rbac_compiler_revision"] != head["rbac_compiler_revision"]
                or latest_document["composition_digest"] != head["composition_digest"]
                or canonicalize(latest_document["policy_dependencies"])
                != canonicalize(head["policy_dependencies"])
                or latest_document["revocation_cursor"] != head["revocation_cursor"]
                or latest_document["created_at"] != head["updated_at"]
            ):
                raise _integrity("latest recovery checkpoint disagrees with the current policy head")
            revision = self._repository.get_revision(
                connection, scope_key, int(head["policy_revision"])
            )
            if revision is None:
                raise _integrity("policy head references an absent policy revision")
            bundle, verified_content_kid = self._validate_stored_revision(
                revision,
                trust_bundle=trust_bundle,
                effective_now_dt=now,
            )
            validate_head_transition(
                head=head,
                bundle=bundle,
                checkpoint=latest_document,
            )
            if bundle["scope"] != head["scope"]:
                raise _integrity("persisted PolicyBundle scope differs from the policy head")
            if bundle["rbac_compiler_owner"] != head["rbac_compiler_owner"] or bundle[
                "rbac_compiler_version"
            ] != head["rbac_compiler_version"] or bundle["rbac_compiler_revision"] != head[
                "rbac_compiler_revision"
            ]:
                raise _integrity("persisted PolicyBundle compiler provenance differs from the policy head")
            if canonicalize(bundle["policy_dependencies"]) != canonicalize(head["policy_dependencies"]):
                raise _integrity("persisted PolicyBundle dependencies differ from the policy head")
            if bundle["composition_digest"] != head["composition_digest"]:
                raise _integrity("persisted PolicyBundle composition_digest differs from the policy head")
            dependencies = list(bundle["policy_dependencies"])
            fragments: list[dict[str, Any]] = []
            rbac_inputs: list[dict[str, Any]] = []
            for dependency in dependencies:
                dependency_scope = dependency["scope"]
                dependency_scope_key = str(dependency_scope["scope_key"])
                dependency_revision = int(dependency["revision"])
                fragment_row = self._repository.get_fragment(
                    connection, dependency_scope_key, dependency_revision
                )
                if fragment_row is None:
                    raise _integrity("persisted policy fragment is absent for a policy dependency")
                if not same_scope(fragment_row.scope, dependency_scope):
                    raise _integrity("persisted policy fragment scope differs from its dependency")
                if fragment_row.policy_revision != dependency_revision:
                    raise _integrity("persisted policy fragment revision differs from its dependency")
                if fragment_row.fragment_digest != dependency["digest"]:
                    raise _integrity("persisted policy fragment digest differs from its dependency")
                if fragment_row.rbac_input_digest != dependency["rbac_input_digest"]:
                    raise _integrity("persisted policy fragment rbac_input_digest differs from its dependency")
                fragment_document = _decode_canonical(
                    fragment_row.canonical_bytes, "persisted policy fragment"
                )
                if set(fragment_document) != {"scope", "policy_revision", "rules", "effective_actions"}:
                    raise _integrity("persisted policy fragment is not the closed normalized object")
                normalized_fragment, recomputed_digest = validate_fragment_document(fragment_document)
                if (
                    recomputed_digest != fragment_row.fragment_digest
                    or canonicalize(normalized_fragment) != canonicalize(fragment_document)
                ):
                    raise _integrity("persisted policy fragment failed frozen revalidation")
                rbac_row = self._repository.get_rbac_input(
                    connection,
                    dependency_scope_key,
                    fragment_row.rbac_input_revision,
                )
                if rbac_row is None:
                    raise _integrity("persisted RBAC input is absent for a policy fragment")
                rbac = self._normalized_input_from_row(
                    rbac_row,
                    type_map=revision.resource_attribute_type_map,
                    expected_scope=dependency_scope,
                )
                if rbac.digest != dependency["rbac_input_digest"]:
                    raise _integrity("persisted RBAC input digest differs from its dependency")
                fragments.append(fragment_document)
                rbac_inputs.append(rbac.document)
            effective_now_text = format_utc_ms(revision.effective_now)
            rebuilt = rebuild_and_validate_provenance(
                bundle=bundle,
                fragments=fragments,
                rbac_inputs=rbac_inputs,
                input_windows=revision.input_windows,
                manifest_actions=revision.manifest_actions,
                resource_attribute_types=revision.resource_attribute_types,
                resource_attribute_type_map=revision.resource_attribute_type_map,
                available_features=revision.available_features,
                effective_now=effective_now_text,
            )
            if (
                rebuilt["provenance_proof_digest"] != revision.provenance_proof_digest
                or canonicalize(rebuilt["provenance_proof"]) != canonicalize(revision.provenance_proof)
            ):
                raise _integrity("rebuilt compiler provenance proof differs from the persisted proof")
            if (
                rebuilt["provenance_proof"]["composition_digest"] != head["composition_digest"]
                or rebuilt["provenance_proof"]["rbac_inputs_digest"] != bundle["rbac_input_digest"]
                or rebuilt["provenance_proof"]["manifest_set_digest"] != bundle["manifest_set_digest"]
            ):
                raise _integrity("rebuilt compiler provenance proof disagrees with the policy head")
            return RecoveryVerification(
                scope_key=scope_key,
                head_revision=int(head["head_revision"]),
                policy_revision=int(head["policy_revision"]),
                content_digest=str(head["content_digest"]),
                head_digest=str(head["head_digest"]),
                checkpoint_revision=latest_checkpoint.checkpoint_revision,
                provenance_proof_digest=revision.provenance_proof_digest,
                verified_content_kid=verified_content_kid,
                verified_head_kid=verified_head_kid,
                verified_checkpoint_kid=verified_checkpoint_kid,
            )

    # ---- provenance validation ----------------------------------------------
    def provenance_validate(
        self,
        context: Any,
        *,
        trust_bundle: Mapping[str, Any],
        effective_now: datetime | None = None,
    ) -> dict[str, Any]:
        return validate_provenance_value(
            context,
            trust_bundle=trust_bundle,
            effective_now=effective_now,
        )
