"""Run gitleaks through its official container.

The upstream pre-commit hook builds gitleaks from Go source. On the Windows
development host that build crashes inside go-re2/wazero before it scans a
single file, so the hook delegates to the same official gitleaks release in
Docker. CI and local runs therefore execute one pinned scanner, and the
platform already requires Docker for its integration and lab stacks.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

GITLEAKS_IMAGE = "ghcr.io/gitleaks/gitleaks:v8.28.0"
REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        print("gitleaks: docker CLI not found; cannot run the pinned scanner", file=sys.stderr)
        return 1

    # The scan skips .env, which holds real keys on purpose, so it must stay out of git.
    tracked = subprocess.run(
        ["git", "ls-files", ".env"],  # noqa: S607
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    ).stdout
    if tracked:
        print("gitleaks: .env must not be committed", file=sys.stderr)
        return 1

    command = [
        docker_bin,
        "run",
        "--rm",
        "-v",
        f"{REPO_ROOT}:/repo",
        "-w",
        "/repo",
        GITLEAKS_IMAGE,
        "detect",
        "--source=/repo",
        "--config=/repo/.gitleaks.toml",
        "--no-git",
        "--redact",
        "-v",
    ]
    return subprocess.run(command, check=False).returncode  # noqa: S603


if __name__ == "__main__":
    raise SystemExit(main())
