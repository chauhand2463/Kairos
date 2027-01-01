"""Launch the Rust Kairos TUI (kairos-tui binary) as the `kairos` command.

Keeping the `apps/tui` package importable (its origin-validation, client and
screen unit tests still exercise it) while making `uv run kairos` start the
new Rust + Ratatui operator console.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

# This file lives at apps/tui/src/tui/rust_launcher.py. The Rust crate lives
# at apps/tui-rs (a sibling of apps/tui).
RUST_TUI_DIR = Path(__file__).resolve().parents[3] / "tui-rs"


def main(argv: list[str] | None = None) -> int:
    argv = list(argv or sys.argv[1:])
    manifest = RUST_TUI_DIR / "Cargo.toml"
    if not manifest.is_file():
        print(f"kairos: Rust TUI manifest not found at {manifest}", file=sys.stderr)
        return 2
    # `cargo run --manifest-path <manifest> -- <binary args>` builds (if needed)
    # and runs kairos-tui, forwarding every argument after `--` to the binary.
    # Keep cwd at the repo root so the binary resolves `.kairos/api-token` and
    # other relative paths against the project root, not the crate directory.
    cmd = ["cargo", "run", "--manifest-path", str(manifest), "--", *argv]
    return subprocess.call(cmd)  # noqa: S603 - fixed command, no shell


if __name__ == "__main__":
    raise SystemExit(main())
