from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import TRUST_BUNDLE_DOMAIN, TRUST_BUNDLE_TYP, verify_compact_jws
from foundation_core.trust import TrustError
from foundation_core.trust_signing import FileEd25519Signer

from trust_support import ISSUED_AT, make_key


def _header(kid: str) -> dict[str, str]:
    return {
        "alg": "EdDSA",
        "kid": kid,
        "typ": TRUST_BUNDLE_TYP,
        "contract_version": "1.0",
        "digest_domain": TRUST_BUNDLE_DOMAIN,
    }


def test_file_ed25519_signer_uses_real_cryptography_and_signs_exact_payload(tmp_path: Path) -> None:
    material = make_key(tmp_path, "real-ed25519")
    signer = material.signer("content-1")
    payload = canonicalize({"issued_at": ISSUED_AT})
    signature = signer.sign_compact(protected=_header("content-1"), payload=payload)
    assert signature.count(".") == 2
    verify_compact_jws(
        signature,
        payload=payload,
        domain=TRUST_BUNDLE_DOMAIN,
        typ=TRUST_BUNDLE_TYP,
        kid="content-1",
        public_jwk=dict(signer.public_jwk),
    )
    with pytest.raises(ContractError) as tampered:
        verify_compact_jws(
            signature,
            payload=payload + b" ",
            domain=TRUST_BUNDLE_DOMAIN,
            typ=TRUST_BUNDLE_TYP,
            kid="content-1",
            public_jwk=dict(signer.public_jwk),
        )
    assert tampered.value.error_code in {"integrity_error", "unauthenticated"}
    assert "BEGIN PRIVATE KEY" not in repr(signer)
    assert material.path.read_text(encoding="utf-8").splitlines()[0] == "-----BEGIN PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("kid", "other-kid"),
        ("alg", "RS256"),
        ("contract_version", "2.0"),
        ("typ", "wrong-typ"),
        ("extra", "not-allowed"),
    ],
)
def test_signer_rejects_wrong_protected_headers(tmp_path: Path, field: str, value: str) -> None:
    material = make_key(tmp_path, f"header-{field}")
    signer = material.signer("content-1")
    header = _header("content-1")
    header[field] = value
    with pytest.raises(TrustError) as error:
        signer.sign_compact(protected=header, payload=b"{}")
    assert error.value.code == "unauthenticated"
    assert "{}" not in str(error.value)


def test_file_signer_rejects_fifo_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "signer.fifo"
    os.mkfifo(fifo, 0o600)
    fifo.chmod(0o600)
    program = """import sys
from foundation_core.trust import TrustError
from foundation_core.trust_signing import FileEd25519Signer
try:
    FileEd25519Signer(sys.argv[1], kid="fifo-test", profile="isolated-local")
except TrustError as error:
    if error.code != "configuration_error":
        raise SystemExit(f"unexpected error code: {error.code}")
else:
    raise SystemExit("expected configuration_error")
"""
    completed = subprocess.run(
        [sys.executable, "-c", program, str(fifo)],
        text=True,
        capture_output=True,
        timeout=2,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_file_signer_rejects_group_readable_symlink_oversize_and_non_ed25519(tmp_path: Path) -> None:
    material = make_key(tmp_path, "permission")
    material.path.chmod(0o640)
    with pytest.raises(TrustError) as permissions:
        material.signer("content-1")
    assert permissions.value.code == "configuration_error"

    material.path.chmod(0o600)
    link = tmp_path / "link.pem"
    link.symlink_to(material.path)
    with pytest.raises(TrustError) as symlink:
        FileEd25519Signer(link, kid="content-1", profile="isolated-local")
    assert symlink.value.code == "configuration_error"

    oversized = tmp_path / "oversize.pem"
    oversized.write_bytes(b"x" * 20_000)
    oversized.chmod(0o600)
    with pytest.raises(TrustError) as size:
        FileEd25519Signer(oversized, kid="content-1", profile="isolated-local")
    assert size.value.code == "configuration_error"

    wrong = tmp_path / "rsa.pem"
    wrong.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    wrong.chmod(0o600)
    with pytest.raises(TrustError) as key_type:
        FileEd25519Signer(wrong, kid="content-1", profile="isolated-local")
    assert key_type.value.code == "configuration_error"
    assert "PRIVATE KEY" not in str(key_type.value)


def test_file_signer_is_never_available_in_production(tmp_path: Path) -> None:
    material = make_key(tmp_path, "production")
    with pytest.raises(TrustError) as error:
        material.signer("content-1", profile="production")
    assert error.value.code == "configuration_error"
    assert "KMS" not in str(error.value)
