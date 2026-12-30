from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json

from foundation_core.trust import (
    PinValidation,
    PublishResult,
    TrustBundle,
    TrustError,
    TrustHead,
    TrustScope,
    ValidatedTrustBundle,
    build_root_rotation_proof as build_rotation_proof_value,
    mapped_contract_error,
    sign_trust_bundle,
    validate_pin_value,
    validate_trust_bundle_value,
)
from foundation_core.trust_config import TrustConfig
from foundation_core.trust_repository import StoredBundleRow, TrustRepository
from foundation_core.trust_signing import TrustSigner


class TrustService:
    """Internal trust service; it is not a public HTTP management API."""

    def __init__(
        self,
        config: TrustConfig,
        *,
        reader_config: TrustConfig | None = None,
        catalog_path: Any = None,
    ) -> None:
        if config.db_user == "foundation_trust_publisher":
            if reader_config is None or reader_config.db_user != "foundation_core_app":
                raise TrustError(
                    "configuration_error",
                    "publisher service requires a separate foundation_core_app reader configuration",
                )
            if reader_config.profile != config.profile:
                raise TrustError("configuration_error", "writer and reader profiles must match")
            writer = config.db
            reader = reader_config.db
        else:
            if reader_config is not None:
                raise TrustError("configuration_error", "read-only app service does not accept another reader config")
            writer = None
            reader = config.db
        self._profile = config.profile
        self._writer_configured = writer is not None
        self._catalog_path = catalog_path
        self._repository = TrustRepository(writer, reader)

    @property
    def profile(self) -> str:
        return self._profile

    def _require_signing_profile(self) -> None:
        if self._profile != "isolated-local":
            raise TrustError(
                "configuration_error",
                "production trust signing is fail-closed: no KMS/HSM adapter is implemented",
            )

    def build_rotation_proof(
        self,
        *,
        old_root: Mapping[str, Any],
        new_root: Mapping[str, Any],
        old_signer: TrustSigner,
        new_signer: TrustSigner,
        trust_domain: str | None = None,
    ) -> dict[str, Any]:
        self._require_signing_profile()
        return build_rotation_proof_value(
            old_root=old_root,
            new_root=new_root,
            old_signer=old_signer,
            new_signer=new_signer,
            trust_domain=trust_domain,
        )

    def sign_bundle(
        self,
        *,
        body: Mapping[str, Any],
        signers: Sequence[TrustSigner],
        now: datetime,
    ) -> dict[str, Any]:
        self._require_signing_profile()
        return sign_trust_bundle(bundle_body=body, signers=signers, effective_now=now)

    def validate_bootstrap_pin(
        self,
        *,
        pin: Mapping[str, Any] | None,
        bundle: Mapping[str, Any],
        now: datetime,
    ) -> PinValidation:
        return validate_pin_value(
            pin,
            bundle,
            effective_now=now,
            catalog_path=self._catalog_path,
        )

    def publish_bundle(
        self,
        *,
        bundle_body: Mapping[str, Any],
        signers: Sequence[TrustSigner],
        pin: Mapping[str, Any] | None,
        expected_head_revision: int | None,
        now: datetime,
    ) -> PublishResult:
        if not self._writer_configured:
            raise TrustError("configuration_error", "read-only trust service cannot publish bundles")
        self._require_signing_profile()
        if pin is None:
            raise TrustError("configuration_error", "publish requires an explicit complete BootstrapTrustPin")
        candidate = self.sign_bundle(body=bundle_body, signers=signers, now=now)
        pin_validation = self.validate_bootstrap_pin(pin=pin, bundle=candidate, now=now)
        outcome = self._repository.publish(candidate, expected_head_revision=expected_head_revision)
        scope = TrustScope(
            trust_domain=str(candidate["trust_domain"]),
            trust_scope=str(candidate["trust_scope"]),
            tenant_id=candidate["tenant_id"] if isinstance(candidate.get("tenant_id"), str) else None,
        )
        snapshot = self._repository.get_revision_and_head_snapshot(
            trust_domain=scope.trust_domain,
            trust_scope=scope.trust_scope,
            tenant_id=scope.tenant_id,
            trust_revision=outcome.trust_revision,
        )
        if snapshot.revision_bundle is None:
            raise TrustError("integrity_error", "committed trust revision is absent during app-role readback")
        stored = self._bundle_from_row(snapshot.revision_bundle, effective_now=now)
        try:
            expected_bytes = canonicalize(candidate)
        except ContractError as error:
            raise mapped_contract_error(error, "published TrustBundle canonicalization") from None
        if (
            stored.canonical_bytes != expected_bytes
            or stored.content_digest != outcome.content_digest
            or stored.verified_kid != pin_validation.verified_kid
        ):
            raise TrustError("integrity_error", "persisted TrustBundle differs from the committed candidate")
        self.validate_bootstrap_pin(pin=pin, bundle=stored.document, now=now)
        if snapshot.head is None or snapshot.head_bundle is None:
            raise TrustError("integrity_error", "current trust head is absent during app-role readback")
        if snapshot.head.trust_revision < outcome.trust_revision:
            raise TrustError("integrity_error", "current trust head regressed below the committed revision")
        head_document = self._decode_canonical_row(snapshot.head_bundle)
        if snapshot.head.trust_revision == outcome.trust_revision:
            if (
                snapshot.head.content_digest != outcome.content_digest
                or snapshot.head_bundle.canonical_bytes != stored.canonical_bytes
            ):
                raise TrustError("integrity_error", "current trust head disagrees with the committed bundle")
        else:
            # A later legal publication may advance the head between the writer commit and
            # app readback. Its immutable canonical row is checked without judging freshness
            # against this earlier publication's effective time.
            if head_document.get("content_digest") != snapshot.head.content_digest:
                raise TrustError("integrity_error", "higher trust head disagrees with its canonical bundle")
        return PublishResult(
            scope=stored.scope,
            trust_revision=outcome.trust_revision,
            content_digest=outcome.content_digest,
            verified_kid=stored.verified_kid,
            head_changed=outcome.head_changed,
            replayed=outcome.replayed,
        )

    def get_head(
        self,
        *,
        trust_domain: str,
        trust_scope: str,
        tenant_id: str | None,
    ) -> TrustHead | None:
        return self._repository.get_head(
            trust_domain=trust_domain,
            trust_scope=trust_scope,
            tenant_id=tenant_id,
        )

    def get_bundle(
        self,
        *,
        trust_domain: str,
        trust_scope: str,
        tenant_id: str | None,
        trust_revision: int,
        effective_now: datetime | None = None,
    ) -> TrustBundle | None:
        row = self._repository.get_bundle(
            trust_domain=trust_domain,
            trust_scope=trust_scope,
            tenant_id=tenant_id,
            trust_revision=trust_revision,
        )
        if row is None:
            return None
        return self._bundle_from_row(row, effective_now=effective_now)

    def _bundle_from_row(
        self,
        row: StoredBundleRow,
        *,
        effective_now: datetime | None,
    ) -> TrustBundle:
        now = effective_now or datetime.now(timezone.utc)
        document = self._decode_and_validate(row, effective_now=now)
        validated = validate_trust_bundle_value(
            document,
            effective_now=now,
            catalog_path=self._catalog_path,
        )
        return TrustBundle(
            scope=row.scope,
            trust_revision=row.trust_revision,
            content_digest=row.content_digest,
            canonical_bytes=row.canonical_bytes,
            document=document,
            verified_kid=validated.verified_kid,
        )

    def _decode_and_validate(
        self,
        row: StoredBundleRow,
        *,
        effective_now: datetime,
    ) -> dict[str, Any]:
        decoded = self._decode_canonical_row(row)
        validated: ValidatedTrustBundle = validate_trust_bundle_value(
            decoded,
            effective_now=effective_now,
            catalog_path=self._catalog_path,
        )
        if validated.content_digest != row.content_digest:
            raise TrustError("integrity_error", "persisted TrustBundle digest failed frozen revalidation")
        return decoded

    @staticmethod
    def _decode_canonical_row(row: StoredBundleRow) -> dict[str, Any]:
        try:
            decoded = parse_json(row.canonical_bytes)
        except ContractError as error:
            raise mapped_contract_error(error, "persisted TrustBundle decoding") from None
        if not isinstance(decoded, dict):
            raise TrustError("integrity_error", "persisted TrustBundle is not a JSON object")
        try:
            if canonicalize(decoded) != row.canonical_bytes:
                raise TrustError("integrity_error", "persisted TrustBundle bytes are not canonical JCS")
        except ContractError as error:
            raise mapped_contract_error(error, "persisted TrustBundle canonicalization") from None
        if (
            decoded.get("trust_domain") != row.scope.trust_domain
            or decoded.get("trust_scope") != row.scope.trust_scope
            or decoded.get("tenant_id") != row.scope.tenant_id
            or decoded.get("trust_revision") != str(row.trust_revision)
            or decoded.get("content_digest") != row.content_digest
        ):
            raise TrustError("integrity_error", "persisted TrustBundle columns disagree with canonical bytes")
        return decoded
