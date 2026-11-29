"""Read-only inventory of the Phase 0 artifacts.

The Phase 0 console is deliberately an *offline viewer*: it reads the frozen
contracts package, the ADR directory and the single `STATUS.md`, and renders
what is actually there. It never contacts a target, never opens a socket, and
never invents assessment progress. Live assessment screens belong to Phase 1
and must be fed by the Application API, not by this module.
"""

from __future__ import annotations

import inspect
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from contracts import ALL_ENUMS, CURRENT_SCHEMA_VERSION
from contracts.registry import SCHEMA_MODELS
from contracts.schema_export import generate_schemas


class Phase0Error(RuntimeError):
    """Raised when the repository layout cannot be read."""


@dataclass(frozen=True)
class MarkdownTable:
    """One Markdown table, tagged with the heading it appears under."""

    section: str
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]

    def cell(self, row: tuple[str, ...], header: str) -> str:
        try:
            return row[self.headers.index(header)]
        except (ValueError, IndexError):
            return ""


@dataclass(frozen=True)
class Adr:
    """A parsed architecture decision record."""

    number: str
    title: str
    status: str
    date: str
    path: Path
    body: str


@dataclass(frozen=True)
class LabTarget:
    """A black-box benchmark target. Endpoints are canonical `lab-net` URLs."""

    name: str
    url: str
    kind: str
    notes: str


# Canonical internal lab endpoints, as decided in ADR 009. No host ports exist
# for these services; workers reach them only through the egress proxy.
LAB_TARGETS: tuple[LabTarget, ...] = (
    LabTarget(
        name="Juice Shop",
        url="http://juice-shop:3000",
        kind="Vulnerable by design",
        notes="OWASP Juice Shop v17.1.1 · lab-net only",
    ),
    LabTarget(
        name="crAPI",
        url="http://crapi-web:80",
        kind="Vulnerable by design",
        notes="OWASP crAPI stack · stateful volumes",
    ),
    LabTarget(
        name="Aegis Shop",
        url="http://aegis-shop:8000",
        kind="Synthetic target",
        notes="Seeded BOLA + missing function-level authz",
    ),
    LabTarget(
        name="Aegis Shop (fixed twin)",
        url="http://aegis-shop-fixed:8000",
        kind="Differential twin",
        notes="Same app, flaws fixed · expected 403 to non-owners",
    ),
    LabTarget(
        name="MailHog",
        url="http://mailhog:8025",
        kind="Lab support",
        notes="crAPI email capture · not scored",
    ),
)


@dataclass(frozen=True)
class Phase0Report:
    """Everything the console renders, loaded once per refresh."""

    root: Path
    schema_version: str
    schemas: dict[str, dict[str, Any]]
    models: dict[str, tuple[str, ...]]
    required: dict[str, tuple[str, ...]]
    enums: dict[str, tuple[str, ...]]
    adrs: tuple[Adr, ...]
    status_markdown: str
    status_tables: tuple[MarkdownTable, ...]
    golden_fixtures: int
    labs: tuple[LabTarget, ...] = LAB_TARGETS

    def table_for(self, *, section: str = "", header: str = "") -> MarkdownTable | None:
        """Return the first status table matching the section and/or header."""

        for table in self.status_tables:
            if section and section.lower() not in table.section.lower():
                continue
            if header and header.lower() not in {name.lower() for name in table.headers}:
                continue
            return table
        return None


def find_repo_root(start: Path | None = None) -> Path:
    """Locate the repository root from an explicit path, cwd or this module."""

    candidates: list[Path] = []
    env_root = os.environ.get("AIHACKER_ROOT")
    if env_root:
        candidates.append(Path(env_root))
    if start is not None:
        candidates.append(Path(start))
    candidates.append(Path.cwd())
    candidates.append(Path(__file__).resolve())

    for candidate in candidates:
        current = candidate if candidate.is_dir() else candidate.parent
        for directory in (current, *current.parents):
            if (directory / "pyproject.toml").is_file() and (
                directory / "contracts" / "schemas"
            ).is_dir():
                return directory
    raise Phase0Error(
        "cannot find the repository root (pyproject.toml + contracts/schemas); "
        "run from the repository or set AIHACKER_ROOT"
    )


def _clean(cell: str) -> str:
    return cell.replace("**", "").replace("`", "").strip()


def parse_markdown_tables(markdown: str) -> tuple[MarkdownTable, ...]:
    """Parse the pipe tables in STATUS.md, keeping their nearest heading."""

    tables: list[MarkdownTable] = []
    section = ""
    lines = markdown.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        heading = re.match(r"^#{1,6}\s+(.*)$", line)
        if heading:
            section = _clean(heading.group(1))
            index += 1
            continue
        if line.startswith("|") and index + 1 < len(lines):
            separator = lines[index + 1].strip()
            if re.match(r"^\|?\s*:?-{3,}", separator):
                headers = tuple(_clean(cell) for cell in line.strip("|").split("|"))
                rows: list[tuple[str, ...]] = []
                index += 2
                while index < len(lines) and lines[index].strip().startswith("|"):
                    cells = tuple(
                        _clean(cell) for cell in lines[index].strip().strip("|").split("|")
                    )
                    if len(cells) == len(headers):
                        rows.append(cells)
                    index += 1
                tables.append(MarkdownTable(section=section, headers=headers, rows=tuple(rows)))
                continue
        index += 1
    return tuple(tables)


def _parse_adr(path: Path) -> Adr:
    body = path.read_text(encoding="utf-8")
    title = path.stem
    number = ""
    for line in body.splitlines():
        heading = re.match(r"^#\s+(.*)$", line)
        if heading:
            heading_text = heading.group(1).strip()
            match = re.match(r"ADR\s+(\d+)\s*[:\-]\s*(.*)$", heading_text, re.IGNORECASE)
            if match:
                number, title = match.group(1), match.group(2).strip()
            else:
                title = heading_text
            break
    status = _labelled_value(body, "Status") or "Unknown"
    date = _labelled_value(body, "Date") or "—"
    return Adr(
        number=number or path.stem,
        title=title,
        status=status,
        date=date,
        path=path,
        body=body,
    )


def _labelled_value(body: str, label: str) -> str:
    pattern = re.compile(
        rf"^\s*(?:[-*]\s*)?(?:\*\*)?{re.escape(label)}(?:\*\*)?\s*:\s*(.+?)\s*$",
        re.IGNORECASE | re.MULTILINE,
    )
    match = pattern.search(body)
    return _clean(match.group(1)) if match else ""


def _model_fields(name: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    model = SCHEMA_MODELS[name]
    schema = model.model_json_schema()
    properties = tuple(schema.get("properties", {}))
    required = tuple(schema.get("required", ()))
    return properties, required


def load_phase0_report(root: Path | None = None) -> Phase0Report:
    """Load the Phase 0 report from disk. Pure reads; no network."""

    repo_root = find_repo_root(root)
    status_path = repo_root / "STATUS.md"
    status_markdown = status_path.read_text(encoding="utf-8") if status_path.is_file() else ""

    adr_paths = sorted((repo_root / "docs" / "adr").glob("*.md"))
    adrs = tuple(_parse_adr(path) for path in adr_paths)

    schemas = generate_schemas()
    models: dict[str, tuple[str, ...]] = {}
    required: dict[str, tuple[str, ...]] = {}
    for name in SCHEMA_MODELS:
        fields, mandatory = _model_fields(name)
        models[name] = fields
        required[name] = mandatory

    enums = {name: tuple(member.value for member in enum) for name, enum in ALL_ENUMS.items()}
    golden_fixtures = len(tuple((repo_root / "tests" / "fixtures" / "golden").glob("*.json")))

    return Phase0Report(
        root=repo_root,
        schema_version=CURRENT_SCHEMA_VERSION,
        schemas=schemas,
        models=models,
        required=required,
        enums=enums,
        adrs=adrs,
        status_markdown=status_markdown,
        status_tables=parse_markdown_tables(status_markdown),
        golden_fixtures=golden_fixtures,
    )


def model_docstring(name: str) -> str:
    """The contract model's own documentation, if it has any."""

    return inspect.getdoc(SCHEMA_MODELS[name]) or "No model docstring."
