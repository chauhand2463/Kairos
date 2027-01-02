"""Launch the Rust Kairos TUI (kairos-tui binary) as the `kairos` command.

Keeping the `apps/tui` package importable (its origin-validation, client and
screen unit tests still exercise it) while making `uv run kairos` start the
new Rust + Ratatui operator console.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

# This file lives at apps/tui/src/tui/rust_launcher.py. The Rust crate lives
# at apps/tui-rs (a sibling of apps/tui).
RUST_TUI_DIR = Path(__file__).resolve().parents[3] / "tui-rs"


def _rust_tool(name: str) -> str | None:
    # A terminal opened before rustup was installed may still have an old PATH.
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    return shutil.which(name) or shutil.which(name, path=str(cargo_home / "bin"))


def _probe(*cmd: str) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=5, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.decode(errors="replace").strip() if result.returncode == 0 else ""


def _has_msvc(arch: str) -> bool:
    # Git and MSYS also ship an unrelated link.exe. Look for the C++ tools.
    cl = shutil.which("cl.exe")
    if cl and Path(cl).with_name("link.exe").is_file():
        return True
    # In a regular PowerShell session Visual Studio is usually off PATH.
    program_files = os.environ.get("PROGRAMFILES(X86)") or os.environ.get("PROGRAMFILES")
    if not program_files:
        return False
    vswhere = Path(program_files) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    target = {"x86_64": "x64", "i686": "x86", "aarch64": "arm64"}[arch]
    return vswhere.is_file() and bool(
        _probe(
            str(vswhere),
            "-products",
            "*",
            "-find",
            rf"VC\Tools\MSVC\**\bin\Host*\{target}\link.exe",
        )
    )


def _windows_host() -> str:
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "x86": "i686", "arm64": "aarch64"}.get(machine)
    if not arch:
        raise RuntimeError(f"unsupported Windows architecture {machine}; set RUSTUP_TOOLCHAIN")
    if _has_msvc(arch):
        return f"{arch}-pc-windows-msvc"
    gcc = shutil.which("gcc.exe")
    if arch != "aarch64" and gcc and _probe(gcc, "-dumpmachine") == f"{arch}-w64-mingw32":
        return f"{arch}-pc-windows-gnu"
    raise RuntimeError(
        "install Visual Studio Build Tools (Desktop development with C++ and a Windows SDK)"
        + (f" or put {arch} MinGW-w64 gcc on PATH" if arch != "aarch64" else "")
        + ", then reopen the terminal"
    )


def _cargo_command() -> list[str]:
    rustup = _rust_tool("rustup")
    if not rustup:
        # Keep supporting native Cargo installations from OS package managers.
        cargo = _rust_tool("cargo")
        if not cargo:
            raise RuntimeError("Rust is missing; install rustup from https://rustup.rs/")
        return [cargo]

    if explicit := os.environ.get("RUSTUP_TOOLCHAIN"):
        return [rustup, "run", explicit, "cargo"]

    # --manifest-path does not make rustup read the crate's toolchain file.
    # Select the host, not just --target: build scripts also need its linker.
    with (RUST_TUI_DIR / "rust-toolchain.toml").open("rb") as file:
        channel = tomllib.load(file)["toolchain"]["channel"]
    if sys.platform == "win32":
        channel = f"{channel}-{_windows_host()}"
    install = [] if os.environ.get("RUSTUP_AUTO_INSTALL") == "0" else ["--install"]
    return [rustup, "run", *install, channel, "cargo"]


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    manifest = RUST_TUI_DIR / "Cargo.toml"
    if not manifest.is_file():
        print(f"kairos: Rust TUI manifest not found at {manifest}", file=sys.stderr)
        return 2
    try:
        # Preserve cwd for .kairos/api-token and other caller-relative paths.
        cmd = [*_cargo_command(), "run", "--locked", "--manifest-path", str(manifest), "--", *argv]
        return subprocess.call(cmd)  # noqa: S603 - argument list, no shell
    except (OSError, RuntimeError, tomllib.TOMLDecodeError, KeyError) as exc:
        print(f"kairos: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
