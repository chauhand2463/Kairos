"""Print the declarative tool registry and local availability as JSON.

This is a read-only diagnostic. It never executes a tool; availability is
resolved with ``shutil.which`` only. It is safe to run without a target and
without Docker.

Usage:
    uv run python scripts/tool_registry_report.py
    uv run python scripts/tool_registry_report.py --pretty
"""

from __future__ import annotations

import argparse
import json

from skill_registry.tools import ToolRegistry


def build_report() -> dict[str, object]:
    registry = ToolRegistry.default()
    tools = []
    for manifest in registry.list():
        availability = registry.availability(manifest.tool_id)
        tools.append(
            {
                "tool_id": manifest.tool_id,
                "name": manifest.name,
                "version": manifest.version,
                "kind": manifest.kind.value,
                "capabilities": manifest.capabilities,
                "risk_level": manifest.risk_level.value,
                "adapter": manifest.adapter,
                "output_format": manifest.output_format,
                "requires_network": manifest.requires_network,
                "enabled_by_default": manifest.enabled_by_default,
                "installed": availability.installed,
                "executable": availability.executable,
                "reason": availability.reason,
            }
        )
    return {"tool_count": len(tools), "tools": tools}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pretty", action="store_true", help="indent the JSON output")
    args = parser.parse_args(argv)
    report = build_report()
    print(json.dumps(report, indent=2 if args.pretty else None, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
