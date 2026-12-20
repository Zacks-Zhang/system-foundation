from __future__ import annotations

import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path


def _assert_isolated(names: list[str]) -> None:
    forbidden = ("conformance", "generator", "foundation_contract", "test", "fixture", "private_key")
    # S06 contract artifacts whose mandated names contain the substring "test"
    # (at-test-ation); the exemption is exact per archive path, every other
    # path carrying "test" is still rejected.
    allowed = {
        "foundation_sdk/_generated/schemas/attestation-request.json",
        "foundation_sdk/_generated/schemas/policy-attestation.json",
            "foundation_sdk/_generated/schemas/fence-attestation.json",
        "foundation_sdk-0.1.0/src/foundation_sdk/_generated/schemas/attestation-request.json",
        "foundation_sdk-0.1.0/src/foundation_sdk/_generated/schemas/policy-attestation.json",
            "foundation_sdk-0.1.0/src/foundation_sdk/_generated/schemas/fence-attestation.json",
    }
    assert not [name for name in names if name not in allowed and any(part in name.lower() for part in forbidden)]
    assert not [name for name in names if name.endswith((".pyc", ".pyo"))]


def test_built_archives_exclude_development_and_test_material(
    repository_root: Path, tmp_path: Path, vectors: dict[str, dict]
) -> None:
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(tmp_path), str(repository_root / "sdks/python")],
        cwd=repository_root,
        check=True,
        capture_output=True,
    )
    wheel = next(tmp_path.glob("*.whl"))
    sdist = next(tmp_path.glob("*.tar.gz"))
    with zipfile.ZipFile(wheel) as archive:
        wheel_names = archive.namelist()
        wheel_contents = [archive.read(name) for name in wheel_names]
        metadata_name = next(name for name in wheel_names if name.endswith(".dist-info/METADATA"))
        metadata = archive.read(metadata_name).decode("utf-8")
    with tarfile.open(sdist) as archive:
        sdist_names = archive.getnames()
        sdist_contents = [archive.extractfile(name).read() for name in sdist_names if archive.getmember(name).isfile()]
    _assert_isolated(wheel_names)
    _assert_isolated(sdist_names)
    assert "foundation_sdk/conformance_probe.py" not in wheel_names
    assert "foundation_sdk/_generated/catalog.json" in wheel_names
    assert "foundation_sdk/_generated/types.py" in wheel_names
    assert "foundation_sdk/workload_jws.py" in wheel_names
    assert "Requires-Dist: cryptography==46.0.3" in metadata
    assert "Requires-Dist: rfc8785==0.1.4" in metadata
    assert "Requires-Dist: jsonschema==4.26.0" in metadata
    assert "Requires-Dist: rfc3986-validator==0.1.1" in metadata
    assert "Requires-Dist: pytest" not in metadata
    assert "Requires-Dist: build" not in metadata
    assert "foundation-sdk-generator" not in metadata

    sign_input = vectors["workload.jws.golden.sign-one"]["input"]
    trust = vectors["workload.jws.golden.verify-one"]["input"]["test_only_trust"]
    forbidden_content = {
        sign_input["test_only_private_jwk"]["d"],
        trust["profile"],
        str(repository_root),
        "contract/generated",
        "foundation_contract",
        *(key["root_id"] for key in trust["keys"]),
        *(key["kid"] for key in trust["keys"]),
        *(key["public_key_jwk"]["x"] for key in trust["keys"]),
    }
    for contents in (wheel_contents, sdist_contents):
        assert not [
            marker
            for marker in forbidden_content
            if any(marker.encode("utf-8") in content for content in contents)
        ]
