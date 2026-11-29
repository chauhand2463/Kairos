"""Write contracts/schemas/*.json from the Pydantic models.

Usage:
    uv run python scripts/export_schemas.py           # write schemas
    uv run python scripts/export_schemas.py --check   # CI: fail if stale
    uv run python scripts/export_schemas.py --record  # release: write + baseline
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from contracts.schema_export import (
    COMPATIBILITY_FILE,
    check_schemas_current,
    record_compatibility,
    write_schemas,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = REPO_ROOT / "contracts" / "schemas"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when schemas are stale")
    mode.add_argument(
        "--record",
        action="store_true",
        help="write schemas and record the current compatibility baseline",
    )
    args = parser.parse_args(argv)

    if args.check:
        errors = check_schemas_current(SCHEMAS_DIR)
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            return 1
        print(f"schemas are current: {SCHEMAS_DIR}")
        return 0

    written = write_schemas(SCHEMAS_DIR)
    if args.record:
        record_compatibility(SCHEMAS_DIR, SCHEMAS_DIR / COMPATIBILITY_FILE)
        print(f"recorded compatibility baseline: {SCHEMAS_DIR / COMPATIBILITY_FILE}")
    for path in written:
        print(path.relative_to(REPO_ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
