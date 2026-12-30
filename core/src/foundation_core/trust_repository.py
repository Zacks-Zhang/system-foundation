from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping

import psycopg
from psycopg.types.json import Jsonb

from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core import db
from foundation_core.config import CoreConfig
from foundation_core.trust import TrustError, TrustHead, TrustScope


_UINT64 = 18_446_744_073_709_551_615
_REVISION = re.compile(r"^(?:0|[1-9][0-9]{0,19})$", re.ASCII)
_STATE_RANK = {"ACTIVE": 0, "RETIRING": 1, "REVOKED": 2}


@dataclass(frozen=True)
class PublicationOutcome:
    trust_revision: int
    content_digest: str
    head_changed: bool
    replayed: bool


@dataclass(frozen=True)
class StoredBundleRow:
    scope: TrustScope
    trust_revision: int
    content_digest: str
    canonical_bytes: bytes


@dataclass(frozen=True)
class StoredReadbackSnapshot:
    revision_bundle: StoredBundleRow | None
    head: TrustHead | None
    head_bundle: StoredBundleRow | None


def _revision(value: Any, label: str) -> int:
    if isinstance(value, str) and _REVISION.fullmatch(value):
        parsed = int(value)
    elif isinstance(value, int) and not isinstance(value, bool):
        parsed = value
    else:
        raise TrustError("integrity_error", f"{label} is not a canonical uint64")
    if not 0 <= parsed <= _UINT64:
        raise TrustError("integrity_error", f"{label} is outside uint64")
    return parsed


def _timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise TrustError("integrity_error", "time field is not canonical")
    try:
        return parse_snapshot_time(value)
    except Exception:
        raise TrustError("integrity_error", "time field is not canonical") from None


def _json_equal(left: Any, right: Any) -> bool:
    try:
        return canonicalize(left) == canonicalize(right)
    except Exception:
        return False


def _same_state(old: str, new: str) -> None:
    old_rank = _STATE_RANK.get(old)
    new_rank = _STATE_RANK.get(new)
    if old_rank is None or new_rank is None or new_rank < old_rank:
        raise TrustError("integrity_error", "trust state cannot move backwards")


class TrustRepository:
    """PostgreSQL persistence for immutable trust bundles and scope heads."""

    def __init__(self, writer: CoreConfig | None, reader: CoreConfig) -> None:
        if reader.db_user != "foundation_core_app":
            raise TrustError("configuration_error", "trust readback must use foundation_core_app")
        if writer is not None:
            if writer.db_user != "foundation_trust_publisher":
                raise TrustError("configuration_error", "trust publication must use foundation_trust_publisher")
            if (writer.db_host, writer.db_port, writer.db_name) != (
                reader.db_host,
                reader.db_port,
                reader.db_name,
            ):
                raise TrustError("configuration_error", "publisher and reader must target the same PostgreSQL database")
        self._writer = writer
        self._reader = reader

    @staticmethod
    def _database_error(error: psycopg.Error) -> TrustError:
        sqlstate = error.sqlstate or "unknown"
        return TrustError("database_error", f"PostgreSQL trust operation failed (SQLSTATE {sqlstate})")

    @staticmethod
    def _set_scope(connection: psycopg.Connection[Any], scope: TrustScope) -> None:
        connection.execute(
            "SELECT set_config('foundation.tenant_id', %s, true)",
            (scope.tenant_id or "",),
        )

    def publish(self, bundle: Mapping[str, Any], *, expected_head_revision: int | None) -> PublicationOutcome:
        if self._writer is None:
            raise TrustError("configuration_error", "publisher database role is not configured")
        expected = None if expected_head_revision is None else _revision(expected_head_revision, "expected head")
        domain = bundle.get("trust_domain")
        trust_scope = bundle.get("trust_scope")
        tenant_id = bundle.get("tenant_id")
        if not isinstance(domain, str) or trust_scope not in {"GLOBAL", "TENANT"}:
            raise TrustError("integrity_error", "TrustBundle scope is invalid")
        if (trust_scope == "TENANT") != isinstance(tenant_id, str):
            raise TrustError("integrity_error", "TrustBundle tenant_id disagrees with its scope")
        scope = TrustScope(trust_domain=domain, trust_scope=trust_scope, tenant_id=tenant_id if isinstance(tenant_id, str) else None)
        revision = _revision(bundle.get("trust_revision"), "trust_revision")
        digest = bundle.get("content_digest")
        if not isinstance(digest, str):
            raise TrustError("integrity_error", "TrustBundle content_digest is missing")
        try:
            canonical_bytes = canonicalize(dict(bundle))
        except Exception:
            raise TrustError("integrity_error", "TrustBundle cannot be represented as canonical JSON") from None
        if len(canonical_bytes) > 16_777_216:
            raise TrustError("integrity_error", "TrustBundle exceeds the persistence size limit")
        scope_key = scope.tenant_id or ""
        try:
            with db.connect(self._writer, application_name="foundation-trust-publisher") as connection:
                with connection.transaction():
                    connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    self._set_scope(connection, scope)
                    connection.execute(
                        "SELECT pg_advisory_xact_lock(foundation_trust.trust_scope_lock_key(%s, %s, %s))",
                        (domain, trust_scope, scope.tenant_id),
                    )
                    roots = bundle.get("roots")
                    root_ids: set[str] = set()
                    if isinstance(roots, list):
                        for root in roots:
                            if isinstance(root, Mapping) and isinstance(root.get("root_id"), str):
                                root_ids.add(root["root_id"])
                    for root_id in sorted(root_ids):
                        connection.execute(
                            "SELECT pg_advisory_xact_lock(foundation_trust.root_usage_lock_key(%s, %s))",
                            (domain, root_id),
                        )

                    head_row = connection.execute(
                        """
                        SELECT trust_revision, content_digest
                        FROM foundation_trust.trust_heads
                        WHERE trust_domain = %s AND trust_scope = %s AND scope_key = %s
                        """,
                        (domain, trust_scope, scope_key),
                    ).fetchone()
                    latest_row = connection.execute(
                        """
                        SELECT trust_revision, content_digest, canonical_bytes
                        FROM foundation_trust.trust_bundles
                        WHERE trust_domain = %s AND trust_scope = %s AND scope_key = %s
                        ORDER BY trust_revision DESC
                        LIMIT 1
                        """,
                        (domain, trust_scope, scope_key),
                    ).fetchone()
                    head_revision = None if head_row is None else int(head_row[0])
                    head_digest = None if head_row is None else str(head_row[1])
                    latest_revision = None if latest_row is None else int(latest_row[0])
                    latest_digest = None if latest_row is None else str(latest_row[1])
                    latest_bytes = None if latest_row is None else bytes(latest_row[2])
                    if latest_revision is None and head_row is not None:
                        raise TrustError("integrity_error", "trust head exists without a persisted bundle")
                    if latest_revision is not None and (
                        head_revision != latest_revision or head_digest != latest_digest
                    ):
                        raise TrustError("integrity_error", "trust head does not point to the latest persisted bundle")
                    if latest_revision is not None and revision < latest_revision:
                        raise TrustError("revision_conflict", "trust_revision is below the persisted scope head")
                    if latest_revision is not None and revision == latest_revision:
                        if (
                            latest_digest == digest
                            and latest_bytes == canonical_bytes
                            and head_digest == digest
                        ):
                            return PublicationOutcome(
                                trust_revision=revision,
                                content_digest=digest,
                                head_changed=False,
                                replayed=True,
                            )
                        raise TrustError(
                            "idempotency_conflict",
                            "trust_revision already exists with different canonical content",
                        )
                    if expected != head_revision:
                        raise TrustError("revision_conflict", "expected head revision does not match the current head")

                    self._apply_candidate(connection, bundle, canonical_bytes=canonical_bytes)
                    connection.execute(
                        """
                        INSERT INTO foundation_trust.trust_bundles
                          (trust_domain, trust_scope, tenant_id, trust_revision, issued_at,
                           not_before, valid_until, max_stale_ms, content_digest, canonical_bytes)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            domain,
                            trust_scope,
                            scope.tenant_id,
                            revision,
                            _timestamp(bundle["issued_at"]),
                            _timestamp(bundle["not_before"]),
                            _timestamp(bundle["valid_until"]),
                            bundle["max_stale_ms"],
                            digest,
                            canonical_bytes,
                        ),
                    )
                    if head_row is None:
                        connection.execute(
                            """
                            INSERT INTO foundation_trust.trust_heads
                              (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                            VALUES (%s, %s, %s, %s, %s)
                            """,
                            (domain, trust_scope, scope.tenant_id, revision, digest),
                        )
                    else:
                        updated = connection.execute(
                            """
                            UPDATE foundation_trust.trust_heads
                            SET trust_revision = %s, content_digest = %s, updated_at = clock_timestamp()
                            WHERE trust_domain = %s AND trust_scope = %s AND scope_key = %s
                              AND trust_revision = %s
                            """,
                            (revision, digest, domain, trust_scope, scope_key, head_revision),
                        )
                        if updated.rowcount != 1:
                            raise TrustError("revision_conflict", "trust head compare-and-swap lost")
                    return PublicationOutcome(
                        trust_revision=revision,
                        content_digest=digest,
                        head_changed=True,
                        replayed=False,
                    )
        except TrustError:
            raise
        except psycopg.Error as error:
            raise self._database_error(error) from None

    def _apply_candidate(
        self,
        connection: psycopg.Connection[Any],
        bundle: Mapping[str, Any],
        *,
        canonical_bytes: bytes,
    ) -> None:
        del canonical_bytes
        domain = str(bundle["trust_domain"])
        roots = bundle.get("roots")
        keys = bundle.get("keys")
        issuers = bundle.get("issuer_trusts")
        proofs = bundle.get("root_rotation_proofs")
        if not all(isinstance(value, list) for value in (roots, keys, issuers, proofs)):
            raise TrustError("integrity_error", "TrustBundle collections are malformed")
        roots_by_id: dict[str, Mapping[str, Any]] = {}
        for root in roots:
            if not isinstance(root, Mapping) or not isinstance(root.get("root_id"), str):
                raise TrustError("integrity_error", "root_id is missing")
            root_id = str(root["root_id"])
            if root_id in roots_by_id:
                raise TrustError("integrity_error", "TrustBundle contains a duplicate root_id")
            roots_by_id[root_id] = root
        keys_by_root: dict[str, list[Mapping[str, Any]]] = {root_id: [] for root_id in roots_by_id}
        for key in keys:
            if not isinstance(key, Mapping) or not isinstance(key.get("root_id"), str):
                raise TrustError("integrity_error", "signing key root_id is missing")
            root_id = str(key["root_id"])
            if root_id not in keys_by_root:
                raise TrustError("integrity_error", "signing key references a missing trust root")
            keys_by_root[root_id].append(key)

        persisted_root_usages: dict[str, set[str]] = {}
        for root_id in sorted(roots_by_id):
            row = connection.execute(
                """
                SELECT usages
                FROM foundation_trust.trust_roots
                WHERE trust_domain = %s AND root_id = %s
                """,
                (domain, root_id),
            ).fetchone()
            if row is not None:
                persisted_root_usages[root_id] = {str(usage) for usage in row[0]}
        for root_id in sorted(roots_by_id):
            root = roots_by_id[root_id]
            usages = root.get("usages")
            if not isinstance(usages, list) or not all(isinstance(usage, str) for usage in usages):
                raise TrustError("integrity_error", "TrustBundle root usages are malformed")
            candidate_usages = set(usages)
            existing_usages = persisted_root_usages.get(root_id)
            # 0001 checks row-time coverage. Narrowing must expose the candidate
            # keys first; new or expanding rows require the root to exist first.
            if existing_usages is not None and candidate_usages < existing_usages:
                for key in keys_by_root[root_id]:
                    self._apply_signing_key(connection, domain, key)
                self._apply_root(connection, domain, root)
            else:
                self._apply_root(connection, domain, root)
                for key in keys_by_root[root_id]:
                    self._apply_signing_key(connection, domain, key)
        for issuer in issuers:
            self._apply_issuer_trust(connection, domain, issuer)
        for proof in proofs:
            self._apply_rotation_proof(connection, domain, proof)

    @staticmethod
    def _canonical_item(value: Mapping[str, Any]) -> bytes:
        try:
            encoded = canonicalize(dict(value))
        except Exception:
            raise TrustError("integrity_error", "trust descriptor is not canonical JSON") from None
        if not 2 <= len(encoded) <= 1_048_576:
            raise TrustError("integrity_error", "trust descriptor is outside the persistence size limits")
        return encoded

    def _apply_root(self, connection: psycopg.Connection[Any], domain: str, root: Mapping[str, Any]) -> None:
        root_id = root.get("root_id")
        if not isinstance(root_id, str):
            raise TrustError("integrity_error", "root_id is missing")
        revised = _revision(root.get("root_revision"), "root_revision")
        encoded = self._canonical_item(root)
        existing = connection.execute(
            """
            SELECT root_revision, public_key_jwk, state, canonical_bytes
            FROM foundation_trust.trust_roots
            WHERE trust_domain = %s AND root_id = %s
            FOR UPDATE
            """,
            (domain, root_id),
        ).fetchone()
        if existing is None:
            connection.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    domain,
                    root_id,
                    revised,
                    root["root_digest"],
                    root["usages"],
                    Jsonb(root["public_key_jwk"]),
                    _timestamp(root["not_before"]),
                    _timestamp(root["valid_until"]),
                    root["state"],
                    encoded,
                ),
            )
            return
        old_revision = int(existing[0])
        if not _json_equal(existing[1], root.get("public_key_jwk")):
            raise TrustError("integrity_error", "trust root public key cannot be replaced in place")
        old_state = str(existing[2])
        new_state = str(root.get("state"))
        if old_revision == revised:
            if bytes(existing[3]) != encoded:
                raise TrustError("revision_conflict", "root_revision cannot be reused for a changed descriptor")
            return
        if revised < old_revision:
            raise TrustError("revision_conflict", "root_revision cannot move backwards")
        if old_state == "REVOKED":
            raise TrustError("integrity_error", "a REVOKED trust root is terminal")
        _same_state(old_state, new_state)
        connection.execute(
            """
            UPDATE foundation_trust.trust_roots
            SET root_revision = %s, root_digest = %s, usages = %s, not_before = %s,
                valid_until = %s, state = %s, canonical_bytes = %s
            WHERE trust_domain = %s AND root_id = %s
            """,
            (
                revised,
                root["root_digest"],
                root["usages"],
                _timestamp(root["not_before"]),
                _timestamp(root["valid_until"]),
                new_state,
                encoded,
                domain,
                root_id,
            ),
        )

    def _apply_signing_key(self, connection: psycopg.Connection[Any], domain: str, key: Mapping[str, Any]) -> None:
        kid = key.get("kid")
        if not isinstance(kid, str):
            raise TrustError("integrity_error", "signing key kid is missing")
        revised = _revision(key.get("key_revision"), "key_revision")
        encoded = self._canonical_item(key)
        existing = connection.execute(
            """
            SELECT root_id, issuer, public_key_jwk, state, key_revision, canonical_bytes
            FROM foundation_trust.signing_keys
            WHERE trust_domain = %s AND kid = %s
            FOR UPDATE
            """,
            (domain, kid),
        ).fetchone()
        if existing is None:
            connection.execute(
                """
                INSERT INTO foundation_trust.signing_keys
                  (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before,
                   valid_until, state, key_revision, canonical_bytes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    domain,
                    kid,
                    key["root_id"],
                    key["issuer"],
                    key["usages"],
                    Jsonb(key["public_key_jwk"]),
                    _timestamp(key["not_before"]),
                    _timestamp(key["valid_until"]),
                    key["state"],
                    revised,
                    encoded,
                ),
            )
            return
        if str(existing[0]) != key.get("root_id") or str(existing[1]) != key.get("issuer"):
            raise TrustError("integrity_error", "signing key identity cannot be replaced in place")
        if not _json_equal(existing[2], key.get("public_key_jwk")):
            raise TrustError("integrity_error", "signing key public material cannot be replaced in place")
        old_revision = int(existing[4])
        old_state = str(existing[3])
        new_state = str(key.get("state"))
        if old_revision == revised:
            if bytes(existing[5]) != encoded:
                raise TrustError("revision_conflict", "key_revision cannot be reused for a changed descriptor")
            return
        if revised < old_revision:
            raise TrustError("revision_conflict", "key_revision cannot move backwards")
        if old_state == "REVOKED":
            raise TrustError("integrity_error", "a REVOKED signing key is terminal")
        _same_state(old_state, new_state)
        connection.execute(
            """
            UPDATE foundation_trust.signing_keys
            SET usages = %s, not_before = %s, valid_until = %s, state = %s,
                key_revision = %s, canonical_bytes = %s
            WHERE trust_domain = %s AND kid = %s
            """,
            (
                key["usages"],
                _timestamp(key["not_before"]),
                _timestamp(key["valid_until"]),
                new_state,
                revised,
                encoded,
                domain,
                kid,
            ),
        )

    def _apply_issuer_trust(self, connection: psycopg.Connection[Any], domain: str, issuer: Mapping[str, Any]) -> None:
        issuer_id = issuer.get("issuer")
        if not isinstance(issuer_id, str):
            raise TrustError("integrity_error", "issuer trust identifier is missing")
        encoded = self._canonical_item(issuer)
        existing = connection.execute(
            """
            SELECT state, canonical_bytes
            FROM foundation_trust.issuer_trusts
            WHERE trust_domain = %s AND issuer = %s
            FOR UPDATE
            """,
            (domain, issuer_id),
        ).fetchone()
        if existing is None:
            connection.execute(
                """
                INSERT INTO foundation_trust.issuer_trusts
                  (trust_domain, issuer, allowed_usages, allowed_actor_kinds, audiences, state,
                   not_before, valid_until, canonical_bytes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    domain,
                    issuer_id,
                    issuer["allowed_usages"],
                    issuer["allowed_actor_kinds"],
                    issuer["audiences"],
                    issuer["state"],
                    _timestamp(issuer["not_before"]),
                    _timestamp(issuer["valid_until"]),
                    encoded,
                ),
            )
            return
        if bytes(existing[1]) == encoded:
            return
        if str(existing[0]) == "REVOKED":
            raise TrustError("integrity_error", "a REVOKED issuer trust is terminal")
        connection.execute(
            """
            UPDATE foundation_trust.issuer_trusts
            SET allowed_usages = %s, allowed_actor_kinds = %s, audiences = %s, state = %s,
                not_before = %s, valid_until = %s, canonical_bytes = %s
            WHERE trust_domain = %s AND issuer = %s
            """,
            (
                issuer["allowed_usages"],
                issuer["allowed_actor_kinds"],
                issuer["audiences"],
                issuer["state"],
                _timestamp(issuer["not_before"]),
                _timestamp(issuer["valid_until"]),
                encoded,
                domain,
                issuer_id,
            ),
        )

    def _apply_rotation_proof(self, connection: psycopg.Connection[Any], domain: str, proof: Mapping[str, Any]) -> None:
        old_revision = _revision(proof.get("old_root_revision"), "old_root_revision")
        new_revision = _revision(proof.get("new_root_revision"), "new_root_revision")
        encoded = self._canonical_item(proof)
        existing = connection.execute(
            """
            SELECT rotation_digest, canonical_bytes
            FROM foundation_trust.root_rotation_proofs
            WHERE trust_domain = %s AND old_root_id = %s AND old_root_revision = %s
              AND new_root_id = %s AND new_root_revision = %s
            """,
            (
                domain,
                proof["old_root_id"],
                old_revision,
                proof["new_root_id"],
                new_revision,
            ),
        ).fetchone()
        if existing is not None:
            if str(existing[0]) != proof.get("rotation_digest") or bytes(existing[1]) != encoded:
                raise TrustError("integrity_error", "rotation proof identity is already bound to different bytes")
            return
        for root_id in (proof["old_root_id"], proof["new_root_id"]):
            root_state = connection.execute(
                """
                SELECT state
                FROM foundation_trust.trust_roots
                WHERE trust_domain = %s AND root_id = %s
                """,
                (domain, root_id),
            ).fetchone()
            if root_state is None:
                raise TrustError("integrity_error", "rotation proof references a missing persisted root")
            if str(root_state[0]) == "REVOKED":
                raise TrustError("integrity_error", "a REVOKED root cannot receive a new rotation proof")
        connection.execute(
            """
            INSERT INTO foundation_trust.root_rotation_proofs
              (trust_domain, old_root_id, old_root_revision, old_root_digest, new_root_id,
               new_root_revision, new_root_digest, new_root_possession_proof, old_root_signature,
               rotation_digest, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                domain,
                proof["old_root_id"],
                old_revision,
                proof["old_root_digest"],
                proof["new_root_id"],
                new_revision,
                proof["new_root_digest"],
                proof["new_root_possession_proof"],
                proof["old_root_signature"],
                proof["rotation_digest"],
                encoded,
            ),
        )

    def get_head(self, *, trust_domain: str, trust_scope: str, tenant_id: str | None) -> TrustHead | None:
        if trust_scope not in {"GLOBAL", "TENANT"} or (trust_scope == "TENANT") != (tenant_id is not None):
            raise TrustError("integrity_error", "trust scope arguments are inconsistent")
        scope = TrustScope(trust_domain=trust_domain, trust_scope=trust_scope, tenant_id=tenant_id)
        try:
            with db.connect(self._reader, application_name="foundation-trust-reader") as connection:
                with connection.transaction():
                    connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                    self._set_scope(connection, scope)
                    row = connection.execute(
                        """
                        SELECT trust_revision, content_digest
                        FROM foundation_trust.trust_heads
                        WHERE trust_domain = %s AND trust_scope = %s AND scope_key = %s
                        """,
                        (trust_domain, trust_scope, tenant_id or ""),
                    ).fetchone()
            if row is None:
                return None
            return TrustHead(scope=scope, trust_revision=int(row[0]), content_digest=str(row[1]))
        except TrustError:
            raise
        except psycopg.Error as error:
            raise self._database_error(error) from None

    def get_bundle(
        self,
        *,
        trust_domain: str,
        trust_scope: str,
        tenant_id: str | None,
        trust_revision: int,
    ) -> StoredBundleRow | None:
        if trust_scope not in {"GLOBAL", "TENANT"} or (trust_scope == "TENANT") != (tenant_id is not None):
            raise TrustError("integrity_error", "trust scope arguments are inconsistent")
        revision = _revision(trust_revision, "trust_revision")
        scope = TrustScope(trust_domain=trust_domain, trust_scope=trust_scope, tenant_id=tenant_id)
        try:
            with db.connect(self._reader, application_name="foundation-trust-reader") as connection:
                with connection.transaction():
                    connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY")
                    self._set_scope(connection, scope)
                    row = connection.execute(
                        """
                        SELECT content_digest, canonical_bytes
                        FROM foundation_trust.trust_bundles
                        WHERE trust_domain = %s AND trust_scope = %s AND scope_key = %s
                          AND trust_revision = %s
                        """,
                        (trust_domain, trust_scope, tenant_id or "", revision),
                    ).fetchone()
            if row is None:
                return None
            return StoredBundleRow(
                scope=scope,
                trust_revision=revision,
                content_digest=str(row[0]),
                canonical_bytes=bytes(row[1]),
            )
        except TrustError:
            raise
        except psycopg.Error as error:
            raise self._database_error(error) from None

    def get_revision_and_head_snapshot(
        self,
        *,
        trust_domain: str,
        trust_scope: str,
        tenant_id: str | None,
        trust_revision: int,
    ) -> StoredReadbackSnapshot:
        """Read one immutable revision and the current head from the same app snapshot."""

        if trust_scope not in {"GLOBAL", "TENANT"} or (trust_scope == "TENANT") != (tenant_id is not None):
            raise TrustError("integrity_error", "trust scope arguments are inconsistent")
        revision = _revision(trust_revision, "trust_revision")
        scope = TrustScope(trust_domain=trust_domain, trust_scope=trust_scope, tenant_id=tenant_id)
        try:
            with db.connect(self._reader, application_name="foundation-trust-readback") as connection:
                with connection.transaction():
                    connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                    self._set_scope(connection, scope)
                    revision_row = connection.execute(
                        """
                        SELECT content_digest, canonical_bytes
                        FROM foundation_trust.trust_bundles
                        WHERE trust_domain = %s AND trust_scope = %s AND scope_key = %s
                          AND trust_revision = %s
                        """,
                        (trust_domain, trust_scope, tenant_id or "", revision),
                    ).fetchone()
                    head_row = connection.execute(
                        """
                        SELECT head.trust_revision, head.content_digest, bundle.canonical_bytes
                        FROM foundation_trust.trust_heads AS head
                        JOIN foundation_trust.trust_bundles AS bundle
                          ON bundle.trust_domain = head.trust_domain
                         AND bundle.trust_scope = head.trust_scope
                         AND bundle.scope_key = head.scope_key
                         AND bundle.trust_revision = head.trust_revision
                         AND bundle.content_digest = head.content_digest
                        WHERE head.trust_domain = %s AND head.trust_scope = %s AND head.scope_key = %s
                        """,
                        (trust_domain, trust_scope, tenant_id or ""),
                    ).fetchone()
            revision_bundle = None
            if revision_row is not None:
                revision_bundle = StoredBundleRow(
                    scope=scope,
                    trust_revision=revision,
                    content_digest=str(revision_row[0]),
                    canonical_bytes=bytes(revision_row[1]),
                )
            head = None
            head_bundle = None
            if head_row is not None:
                head_revision = int(head_row[0])
                head_digest = str(head_row[1])
                head = TrustHead(scope=scope, trust_revision=head_revision, content_digest=head_digest)
                head_bundle = StoredBundleRow(
                    scope=scope,
                    trust_revision=head_revision,
                    content_digest=head_digest,
                    canonical_bytes=bytes(head_row[2]),
                )
            return StoredReadbackSnapshot(
                revision_bundle=revision_bundle,
                head=head,
                head_bundle=head_bundle,
            )
        except TrustError:
            raise
        except psycopg.Error as error:
            raise self._database_error(error) from None
