"""Regenerate checked-in golden contract fixtures from tests/fixtures/samples.py.

Run only when a contract change is intentional and versioned:
    uv run python scripts/write_golden_fixtures.py
"""

from __future__ import annotations

import json
from pathlib import Path

from tests.fixtures.samples import sample_contracts

REPO_ROOT = Path(__file__).resolve().parents[1]
GOLDEN_DIR = REPO_ROOT / "tests" / "fixtures" / "golden"


def main() -> int:
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    for stem, model in sorted(sample_contracts().items()):
        data = json.loads(model.model_dump_json())
        rendered = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        (GOLDEN_DIR / f"{stem}.json").write_text(rendered, encoding="utf-8")
        print(f"wrote tests/fixtures/golden/{stem}.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
