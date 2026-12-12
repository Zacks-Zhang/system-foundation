from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from .canonical import decode_base64, encode_base64
from .errors import FixtureError
from .jsonio import StrictJsonError, strict_json_loads
from .loader import load_documents, validate_case_document, validate_matrix_document
from .reference import FeatureCatalog, ReferenceResult, evaluate, load_feature_catalog

HERE = Path(__file__).resolve().parent
FROZEN_MATRIX_SHA256 = (
    "sha256:87a06b0dd536d786dd150e985fb5da43608f46516235bf440ddf59e40a0c47ed"
)


class RunFailure(RuntimeError):
    pass


def _projection(result: Any) -> dict[str, Any]:
    return {
        "accepted": result.accepted,
        "canonical_base64": encode_base64(result.canonical)
        if result.canonical is not None
        else None,
        "digest": result.digest,
        "error_code": result.error_code,
        "side_effects": []
        if result.side_effect_count == 0
        else ["unexpected_side_effect"],
    }


def run_document(
    cases: dict[str, Any],
    matrix: dict[str, Any],
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> dict[str, Any]:
    cases = validate_case_document(cases)
    validate_matrix_document(matrix, cases)
    catalog = feature_catalog or load_feature_catalog()
    accepted = 0
    by_family: dict[str, dict[str, int]] = {}
    for case in cases["cases"]:
        try:
            payload = strict_json_loads(decode_base64(case["input_base64"]))
        except StrictJsonError:
            result = ReferenceResult(
                accepted=False,
                canonical=None,
                digest=None,
                error_code="invalid_request",
            )
        else:
            result = evaluate(case["operation"], payload, feature_catalog=catalog)
        actual = _projection(result)
        if actual != case["expected"]:
            fields = sorted(
                key
                for key in case["expected"]
                if actual.get(key) != case["expected"].get(key)
            )
            raise RunFailure(f"{case['case_id']}: expected mismatch in {fields}")
        if result.side_effect_count != 0:
            raise RunFailure(
                f"{case['case_id']}: semantic evaluation produced side effects"
            )
        accepted += int(result.accepted)
        family = case["matrix_refs"][0].removeprefix("matrix.")
        counters = by_family.setdefault(
            family, {"accepted": 0, "rejected": 0, "total": 0}
        )
        counters["total"] += 1
        counters["accepted" if result.accepted else "rejected"] += 1
    return {
        "status": "PASS",
        "cases": len(cases["cases"]),
        "accepted": accepted,
        "rejected": len(cases["cases"]) - accepted,
        "by_family": by_family,
        "side_effect_count": 0,
        "feature_catalog": {
            "contract_version": catalog.contract_version,
            "sha256": catalog.sha256,
            "supported_features": sorted(catalog.supported_features),
        },
    }


def run_fixture(case_path: Path, matrix_path: Path) -> dict[str, Any]:
    matrix_bytes = matrix_path.resolve().read_bytes()
    actual_matrix_digest = "sha256:" + hashlib.sha256(matrix_bytes).hexdigest()
    if actual_matrix_digest != FROZEN_MATRIX_SHA256:
        raise FixtureError("matrix digest differs from the source-frozen oracle anchor")
    cases, matrix = load_documents(case_path, matrix_path)
    return run_document(cases, matrix)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the S05 semantic oracle fixtures")
    parser.add_argument("--cases", type=Path, default=HERE / "cases.json")
    parser.add_argument("--matrix", type=Path, default=HERE / "matrix.json")
    args = parser.parse_args()
    try:
        report = run_fixture(args.cases, args.matrix)
    except (FixtureError, RunFailure) as error:
        print(json.dumps({"status": "FAIL", "error": str(error)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
