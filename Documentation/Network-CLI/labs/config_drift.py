"""Compare two approved local text snapshots without disclosing configuration."""
import argparse
import hashlib
import json
from pathlib import Path


def compare(expected: Path, observed: Path) -> tuple[dict, int]:
    try:
        left = expected.read_bytes()
        right = observed.read_bytes()
        left.decode("utf-8")
        right.decode("utf-8")
        if not left.strip() or not right.strip():
            raise ValueError("empty snapshot")
    except (OSError, UnicodeError, ValueError) as exc:
        return {"status": "unknown", "error_type": type(exc).__name__}, 2
    same = left == right
    return {
        "status": "identical" if same else "drift",
        "expected_sha256": hashlib.sha256(left).hexdigest(),
        "observed_sha256": hashlib.sha256(right).hexdigest(),
        "expected_lines": len(left.splitlines()),
        "observed_lines": len(right.splitlines()),
    }, 0 if same else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected", type=Path)
    parser.add_argument("observed", type=Path)
    args = parser.parse_args()
    result, code = compare(args.expected, args.observed)
    print(json.dumps(result))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
