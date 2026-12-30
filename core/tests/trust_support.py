from __future__ import annotations

import base64
import copy
import hashlib
import os
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from psycopg import sql
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import trust_root_digest
from foundation_core import migrations
from foundation_core.config import CoreConfig
from foundation_core.trust_config import TrustConfig
from foundation_core.trust_service import TrustService
from foundation_core.trust_signing import FileEd25519Signer


TRUST_DOMAIN = "foundation-main"
TRUST_NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
ISSUED_AT = "2026-12-30T11:59:00.000Z"
NOT_BEFORE = "2026-12-30T00:00:00.000Z"
VALID_UNTIL = "2027-02-01T00:00:00.000Z"
ISSUER = "https://issuer.foundation.example.test"
AUDIENCE = "https://audience.foundation.example.test"


@dataclass(frozen=True)
class KeyMaterial:
    name: str
    path: Path
    public_jwk: dict[str, str]

    def signer(self, kid: str, *, profile: str = "isolated-local") -> FileEd25519Signer:
        return FileEd25519Signer(self.path, kid=kid, profile=profile)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def public_key_thumbprint(jwk: dict[str, str]) -> str:
    thumbprint_input = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
    return _b64url(hashlib.sha256(canonicalize(thumbprint_input)).digest())


def make_key(tmp_path: Path, name: str) -> KeyMaterial:
    private_key = Ed25519PrivateKey.generate()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path = tmp_path / f"{name}.pem"
    path.write_bytes(pem)
    path.chmod(0o600)
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return KeyMaterial(
        name=name,
        path=path,
        public_jwk={"kty": "OKP", "crv": "Ed25519", "x": _b64url(raw_public)},
    )


def root_descriptor(
    material: KeyMaterial,
    *,
    trust_domain: str,
    root_id: str,
    root_revision: str = "1",
    state: str = "ACTIVE",
    usages: tuple[str, ...] = ("CONTENT",),
    not_before: str = NOT_BEFORE,
    valid_until: str = VALID_UNTIL,
) -> dict[str, Any]:
    root = {
        "root_id": root_id,
        "root_revision": root_revision,
        "root_digest": "",
        "usages": list(usages),
        "public_key_jwk": dict(material.public_jwk),
        "not_before": not_before,
        "valid_until": valid_until,
        "state": state,
    }
    root["root_digest"] = trust_root_digest(
        {
            "trust_domain": trust_domain,
            "root_id": root_id,
            "usages": list(usages),
            "public_key_jwk": dict(material.public_jwk),
        }
    )
    return root


def signing_key_descriptor(
    material: KeyMaterial,
    *,
    kid: str,
    root_id: str,
    key_revision: str = "1",
    state: str = "ACTIVE",
    usages: tuple[str, ...] = ("CONTENT",),
    issuer: str = ISSUER,
    not_before: str = NOT_BEFORE,
    valid_until: str = VALID_UNTIL,
) -> dict[str, Any]:
    return {
        "kid": kid,
        "root_id": root_id,
        "issuer": issuer,
        "usages": list(usages),
        "public_key_jwk": dict(material.public_jwk),
        "not_before": not_before,
        "valid_until": valid_until,
        "state": state,
        "key_revision": key_revision,
    }


def issuer_trust_descriptor(
    *,
    issuer: str = ISSUER,
    state: str = "ACTIVE",
    not_before: str = NOT_BEFORE,
    valid_until: str = VALID_UNTIL,
) -> dict[str, Any]:
    return {
        "issuer": issuer,
        "allowed_usages": ["ACTOR_ASSERTION"],
        "allowed_actor_kinds": ["END_USER"],
        "audiences": [AUDIENCE],
        "state": state,
        "not_before": not_before,
        "valid_until": valid_until,
    }


def pin_for_root(*, trust_domain: str, root: dict[str, Any], min_root_revision: str | None = None) -> dict[str, Any]:
    jwk = dict(root["public_key_jwk"])
    return {
        "trust_domain": trust_domain,
        "root_id": root["root_id"],
        "min_root_revision": min_root_revision or root["root_revision"],
        "root_digest": root["root_digest"],
        "public_key_jwk": jwk,
        "public_key_thumbprint": public_key_thumbprint(jwk),
    }


def bundle_body(
    *,
    trust_revision: str,
    roots: list[dict[str, Any]],
    keys: list[dict[str, Any]],
    issuer_trusts: list[dict[str, Any]] | None = None,
    root_rotation_proofs: list[dict[str, Any]] | None = None,
    trust_domain: str = TRUST_DOMAIN,
    trust_scope: str = "GLOBAL",
    tenant_id: str | None = None,
    issued_at: str = ISSUED_AT,
) -> dict[str, Any]:
    return {
        "schema": "omni.foundation.trust-bundle.v1",
        "contract_version": "1.0",
        "trust_domain": trust_domain,
        "trust_scope": trust_scope,
        "tenant_id": tenant_id,
        "trust_revision": trust_revision,
        "issued_at": issued_at,
        "not_before": NOT_BEFORE,
        "valid_until": VALID_UNTIL,
        "max_stale_ms": 300_000,
        "roots": roots,
        "root_rotation_proofs": list(root_rotation_proofs or []),
        "keys": keys,
        "issuer_trusts": list(issuer_trusts or [issuer_trust_descriptor()]),
    }


@dataclass(frozen=True)
class InitialTrust:
    trust_domain: str
    root_id: str
    kid: str
    root_key: KeyMaterial
    content_key: KeyMaterial
    root_signer: FileEd25519Signer
    content_signer: FileEd25519Signer
    root: dict[str, Any]
    key: dict[str, Any]
    body: dict[str, Any]
    pin: dict[str, Any]


def initial_trust(
    tmp_path: Path,
    *,
    trust_revision: str = "1",
    trust_domain: str = TRUST_DOMAIN,
    trust_scope: str = "GLOBAL",
    tenant_id: str | None = None,
    root_id: str = "root-primary",
    kid: str = "content-primary",
    issued_at: str = ISSUED_AT,
) -> InitialTrust:
    root_key = make_key(tmp_path, f"{root_id}-root")
    content_key = make_key(tmp_path, f"{kid}-content")
    root = root_descriptor(root_key, trust_domain=trust_domain, root_id=root_id)
    key = signing_key_descriptor(content_key, kid=kid, root_id=root_id)
    body = bundle_body(
        trust_revision=trust_revision,
        roots=[root],
        keys=[key],
        trust_domain=trust_domain,
        trust_scope=trust_scope,
        tenant_id=tenant_id,
        issued_at=issued_at,
    )
    return InitialTrust(
        trust_domain=trust_domain,
        root_id=root_id,
        kid=kid,
        root_key=root_key,
        content_key=content_key,
        root_signer=root_key.signer(root_id),
        content_signer=content_key.signer(kid),
        root=root,
        key=key,
        body=body,
        pin=pin_for_root(trust_domain=trust_domain, root=root),
    )


def revised_body(body: dict[str, Any], *, trust_revision: str, issued_at: str | None = None) -> dict[str, Any]:
    revised = copy.deepcopy(body)
    revised["trust_revision"] = trust_revision
    if issued_at is not None:
        revised["issued_at"] = issued_at
    return revised


def seed_tenant(real_database: Any, tenant_id: str) -> None:
    connection = real_database.admin_connection(real_database.db_name)
    try:
        record = {"tenant_id": tenant_id, "state": "ACTIVE", "revision": "1"}
        connection.execute(
            """
            INSERT INTO foundation_identity.tenants (tenant_id, state, revision, canonical_bytes)
            VALUES (%s, 'ACTIVE', 1, %s)
            """,
            (tenant_id, canonicalize(record)),
        )
    finally:
        connection.close()


@dataclass(frozen=True)
class TrustStack:
    real_database: Any
    publisher: TrustConfig
    reader: TrustConfig
    service: TrustService
    publisher_password_file: Path


@pytest.fixture
def trust_stack(real_database: Any) -> TrustStack:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    publisher_file_value = os.environ.get("FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE")
    if not publisher_file_value:
        raise RuntimeError("FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE is required; run through core/scripts/ci.sh")
    publisher_file = Path(publisher_file_value)
    try:
        publisher_password = publisher_file.read_text(encoding="utf-8").rstrip("\n")
    except OSError:
        raise RuntimeError("cannot read publisher password file") from None
    if not publisher_password:
        raise RuntimeError("publisher password file is empty")
    admin = real_database.admin_connection(real_database.db_name)
    try:
        admin.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO foundation_trust_publisher").format(
                sql.Identifier(real_database.db_name)
            )
        )
    finally:
        admin.close()
    publisher_core: CoreConfig = replace(
        real_database.app,
        db_user="foundation_trust_publisher",
        db_password=publisher_password,
        db_password_file=publisher_file,
    )
    publisher = TrustConfig(db=publisher_core, profile="isolated-local")
    reader = TrustConfig(db=real_database.app, profile="isolated-local")
    service = TrustService(publisher, reader_config=reader)
    return TrustStack(
        real_database=real_database,
        publisher=publisher,
        reader=reader,
        service=service,
        publisher_password_file=publisher_file,
    )
