"""Allow `python -m tui` to launch the console."""

from __future__ import annotations

from tui.main import main

if __name__ == "__main__":
    raise SystemExit(main())
