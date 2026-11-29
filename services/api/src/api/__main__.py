"""Allow ``python -m api`` to invoke the CLI."""

from __future__ import annotations

from api.cli import main

raise SystemExit(main())
