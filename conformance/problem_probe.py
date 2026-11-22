from __future__ import annotations

import argparse
import json
from pathlib import Path

from foundation_sdk import ContractError, map_error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vector", type=Path, required=True)
    args = parser.parse_args()
    vectors = json.loads(args.vector.read_text(encoding="utf-8"))["vectors"]
    results = []
    for vector in vectors:
        result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None, "response": None}
        try:
            inputs = dict(vector["input"])
            result["response"] = map_error(inputs.pop("cause"), **inputs)
            result["accepted"] = True
        except ContractError as error:
            result["error_code"] = error.error_code
        results.append(result)
    print(json.dumps(results, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
