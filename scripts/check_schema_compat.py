"""CI compatibility gate for exported contracts.

Fails when a checked-in schema is stale, or when a model changed without
either a schema_version bump or a recorded compatibility note.
"""

from __future__ import annotations

import sys
from pathlib import Path

from contracts.schema_export import COMPATIBILITY_FILE, check_compatibility

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = REPO_ROOT / "contracts" / "schemas"


def main() -> int:
    errors = check_compatibility(SCHEMAS_DIR, SCHEMAS_DIR / COMPATIBILITY_FILE)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("schema compatibility gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
