"""Visual identity, semantic formatters, and animation helpers for the Kairos TUI."""

from __future__ import annotations

import json
from collections.abc import Mapping
from urllib.parse import urlsplit, urlunsplit

from rich.markup import escape
from rich.text import Text
from textual.theme import Theme

# ---------------------------------------------------------------------------
# Color palette — "Kairos Obsidian" cybersecurity console
# ---------------------------------------------------------------------------
BG_CANVAS = "#0a0e14"
BG_SURFACE = "#111722"
BG_ELEVATED = "#161e2e"
BG_HOVER = "#1d283d"
BG_INPUT = "#0d131d"

BORDER_SUBTLE = "#253046"
BORDER_ACTIVE = "#38bdf8"
BORDER_DANGER = "#fb7185"
BORDER_SUCCESS = "#34d399"
BORDER_WARNING = "#fbbf24"

TEXT_PRIMARY = "#eef2f6"
TEXT_SECONDARY = "#94a3b8"
TEXT_MUTED = "#64748b"
TEXT_DANGER = "#fb7185"

ACCENT_CYAN = "#38bdf8"
ACCENT_BLUE = "#60a5fa"
ACCENT_INDIGO = "#818cf8"
ACCENT_TEAL = "#2dd4bf"
COLOR_SUCCESS = "#34d399"
COLOR_WARNING = "#fbbf24"
COLOR_DANGER = "#fb7185"
COLOR_PURPLE = "#c084fc"

# Animated brand gradient stops for splash sweep
SPLASH_GRADIENT: tuple[str, ...] = (
    "#38bdf8",
    "#47b4fa",
    "#5aa6fc",
    "#7097fc",
    "#818cf8",
    "#60a5fa",
    "#2dd4bf",
    "#34d399",
    "#2dd4bf",
    "#38bdf8",
)

KAIROS_THEME = Theme(
    name="kairos-obsidian",
    primary=ACCENT_CYAN,
    secondary=ACCENT_INDIGO,
    accent=ACCENT_TEAL,
    foreground=TEXT_PRIMARY,
    background=BG_CANVAS,
    surface=BG_SURFACE,
    panel=BG_ELEVATED,
    success=COLOR_SUCCESS,
    warning=COLOR_WARNING,
    error=COLOR_DANGER,
    dark=True,
    variables={
        "block-cursor-background": "#1e3a5f",
        "block-cursor-foreground": TEXT_PRIMARY,
        "footer-background": BG_SURFACE,
        "footer-key-foreground": ACCENT_CYAN,
        "footer-description-foreground": TEXT_SECONDARY,
        "input-cursor-background": ACCENT_CYAN,
        "input-selection-background": "#1e3a5f 60%",
        "scrollbar": BORDER_SUBTLE,
        "scrollbar-hover": ACCENT_CYAN,
        "scrollbar-active": ACCENT_BLUE,
        "scrollbar-background": BG_CANVAS,
        "scrollbar-corner-color": BG_CANVAS,
    },
)

# Compact and full block-letter wordmarks for the splash screen
LOGO_FULL: tuple[str, ...] = (
    "██╗  ██╗ █████╗ ██╗██████╗  ██████╗ ███████╗",
    "██║ ██╔╝██╔══██╗██║██╔══██╗██╔═══██╗██╔════╝",
    "█████╔╝ ███████║██║██████╔╝██║   ██║███████╗",
    "██╔═██╗ ██╔══██║██║██╔══██╗██║   ██║╚════██║",
    "██║  ██╗██║  ██║██║██║  ██║╚██████╔╝███████║",
    "╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝",
)

LOGO_COMPACT: tuple[str, ...] = (
    "▀█▀ ▄▀█ █ █▀█ █▀█ █▀▀",
    " █▄ █▀█ █ █▀▄ █▄█ ▄▄█",
)

PULSE_FRAMES: tuple[str, ...] = ("●", "◉", "◎", "◉")
SPINNER_FRAMES: tuple[str, ...] = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")

SPLASH_STAGES: tuple[tuple[int, str], ...] = (
    (18, "Initializing assessment shell"),
    (44, "Binding strict contract boundary"),
    (72, "Preparing scope & policy guardrails"),
    (96, "Connecting to Application API"),
    (100, "Ready"),
)


def markup(value: object) -> str:
    """Safely escape any dynamic contract value for Rich markup."""

    return escape(str(value))


def render_gradient_logo(lines: tuple[str, ...], phase: float) -> Text:
    """Render a multi-line logo with a smooth diagonal shimmer sweep."""

    palette_len = len(SPLASH_GRADIENT)
    rendered = Text(no_wrap=True)
    for row_idx, line in enumerate(lines):
        if row_idx > 0:
            rendered.append("\n")
        for col_idx, char in enumerate(line):
            if char == " ":
                rendered.append(char)
                continue
            stop = int((col_idx * 0.28 + row_idx * 0.55 + phase) % palette_len)
            rendered.append(char, style=f"bold {SPLASH_GRADIENT[stop]}")
    return rendered


def render_progress_bar(ratio: float, width: int = 38, *, show_percent: bool = False) -> Text:
    """Render a crisp smooth progress bar using partial-block glyphs."""

    clamped = max(0.0, min(1.0, ratio))
    full_exact = clamped * width
    full_cells = int(full_exact)
    frac = full_exact - full_cells
    partials = " ▏▎▍▌▋▊▉█"
    partial_idx = int(frac * (len(partials) - 1))

    bar = Text(no_wrap=True)
    filled_color = COLOR_SUCCESS if clamped >= 0.999 else ACCENT_CYAN
    if full_cells > 0:
        bar.append("█" * full_cells, style=filled_color)
    remaining = width - full_cells
    if remaining > 0:
        if partial_idx > 0:
            bar.append(partials[partial_idx], style=ACCENT_TEAL)
            remaining -= 1
        if remaining > 0:
            bar.append("─" * remaining, style=BORDER_SUBTLE)
    if show_percent:
        bar.append(f" {round(clamped * 100):3d}%", style=f"bold {filled_color}")
    return bar


def render_budget_bar(used: int, maximum: int, width: int = 8) -> Text:
    """Compact inline budget bar for DataTable cells."""

    safe_max = max(1, maximum)
    ratio = min(1.0, max(0.0, used / safe_max))
    filled = round(ratio * width)
    if used > 0 and filled == 0:
        filled = 1
    if ratio >= 0.9:
        color = COLOR_DANGER
    elif ratio >= 0.7:
        color = COLOR_WARNING
    else:
        color = ACCENT_CYAN
    text = Text(no_wrap=True)
    text.append("█" * filled, style=color)
    text.append("░" * (width - filled), style=BORDER_SUBTLE)
    text.append(f" {used}/{maximum}", style=TEXT_SECONDARY)
    return text


def state_text(value: str) -> Text:
    """Color-coded assessment/task/session lifecycle status badge."""

    upper = value.upper()
    if upper in {"COMPLETED", "VERIFIED", "AUTHENTICATED", "PASSED", "OK", "HEALTHY", "SUCCEEDED"}:
        return Text(f"● {value}", style=f"bold {COLOR_SUCCESS}")
    if upper in {"PREFLIGHT", "AUTHORIZED", "EXECUTION", "RUNNING", "IN_PROGRESS", "ACTIVE"}:
        return Text(f"◉ {value}", style=f"bold {ACCENT_TEAL}")
    if upper in {"CREATED", "PENDING", "QUEUED"}:
        return Text(f"○ {value}", style=f"bold {ACCENT_CYAN}")
    if upper in {
        "BLOCKED",
        "FAILED",
        "CANCELLED",
        "ERROR",
        "INVALID",
        "EXPIRED",
        "TIMED_OUT",
    }:
        return Text(f"▲ {value}", style=f"bold {COLOR_DANGER}")
    if upper in {"PAUSED", "PARTIAL", "INCONCLUSIVE", "DEGRADED", "TRUNCATED"}:
        return Text(f"◆ {value}", style=f"bold {COLOR_WARNING}")
    if value:
        return Text(value, style=f"bold {COLOR_WARNING}")
    return Text("—", style=TEXT_MUTED)


def decision_text(value: str) -> Text:
    """Color-coded ALLOW / DENY / WARN badge."""

    upper = value.upper()
    if upper == "ALLOW":
        return Text(f"✓ {value}", style=f"bold {COLOR_SUCCESS}")
    if upper == "DENY":
        return Text(f"✕ {value}", style=f"bold {COLOR_DANGER}")
    if upper in {"WARN", "REVIEW"}:
        return Text(f"◆ {value}", style=f"bold {COLOR_WARNING}")
    if not value or value == "—":
        return Text("—", style=TEXT_MUTED)
    return Text(value, style=TEXT_SECONDARY)


def method_text(method: str) -> Text:
    """Color-coded HTTP method tag."""

    upper = method.upper()
    color_map = {
        "GET": ACCENT_CYAN,
        "HEAD": ACCENT_BLUE,
        "OPTIONS": TEXT_SECONDARY,
        "POST": COLOR_WARNING,
        "PUT": COLOR_PURPLE,
        "PATCH": COLOR_PURPLE,
        "DELETE": COLOR_DANGER,
    }
    return Text(upper, style=f"bold {color_map.get(upper, TEXT_SECONDARY)}")


def risk_text(value: str) -> Text:
    """Color-coded RiskLevel badge."""

    upper = value.upper()
    if upper == "PASSIVE":
        return Text(value, style=ACCENT_CYAN)
    if upper == "LOW":
        return Text(value, style=COLOR_SUCCESS)
    if upper == "CONTROLLED":
        return Text(value, style=f"bold {COLOR_WARNING}")
    if upper == "STATE_CHANGING":
        return Text(value, style=f"bold {COLOR_DANGER}")
    return Text(value, style=TEXT_SECONDARY)


def event_type_text(value: str) -> Text:
    """Highlight event types semantically without altering the underlying string."""

    upper = value.upper()
    if any(token in upper for token in ("FAILED", "ERROR", "CANCELLED", "DENY", "BLOCKED")):
        return Text(value, style=f"bold {COLOR_DANGER}")
    if any(token in upper for token in ("PAUSED", "WARNING", "POLICY")):
        return Text(value, style=f"bold {COLOR_WARNING}")
    if any(token in upper for token in ("COMPLETED", "VERIFIED", "RESUMED", "ALLOW", "CONFIRMED")):
        return Text(value, style=f"bold {COLOR_SUCCESS}")
    if any(token in upper for token in ("CREATED", "STATE_CHANGED", "STARTED", "EVIDENCE")):
        return Text(value, style=f"bold {ACCENT_CYAN}")
    if any(token in upper for token in ("GATEWAY", "TOOL_RUN")):
        return Text(value, style=f"bold {ACCENT_TEAL}")
    return Text(value, style=TEXT_PRIMARY)


def pill_markup(label: str, ok: bool, *, ok_text: str = "OK", bad_text: str = "DOWN") -> str:
    """Render a compact status pill with Rich markup."""

    if ok:
        return f"[{COLOR_SUCCESS}]● {markup(label)}:{markup(ok_text)}[/]"
    return f"[bold {COLOR_DANGER}]▲ {markup(label)}:{markup(bad_text)}[/]"


def short_timestamp(iso_value: str) -> str:
    """Format an ISO timestamp compactly for table cells while preserving full value in detail."""

    if "T" not in iso_value:
        return iso_value
    date_part, time_part = iso_value.split("T", 1)
    # Trim fractional seconds and timezone suffix for compact display
    time_core = time_part.split("+", 1)[0].split("Z", 1)[0].split("-", 1)[0]
    time_core = time_core.split(".", 1)[0]
    return f"{date_part} {time_core}"


def format_http_preview(raw_preview: str) -> str:
    """Apply subtle, safe Rich syntax tinting to a redacted HTTP exchange preview."""

    lines = raw_preview.splitlines()
    if not lines:
        return ""
    output: list[str] = []
    in_body = False
    for idx, line in enumerate(lines):
        escaped = escape(line)
        if idx == 0:
            if escaped.startswith("HTTP/"):
                color = COLOR_SUCCESS
                if " 4" in escaped or " 5" in escaped:
                    color = COLOR_DANGER
                elif " 3" in escaped:
                    color = COLOR_WARNING
                output.append(f"[bold {color}]{escaped}[/]")
            else:
                output.append(f"[bold {ACCENT_CYAN}]{escaped}[/]")
            continue
        if not in_body and line == "":
            in_body = True
            output.append("")
            continue
        if not in_body and ":" in line:
            name, rest = line.split(":", 1)
            output.append(f"[{ACCENT_INDIGO}]{escape(name)}[/][{TEXT_MUTED}]:[/]{escape(rest)}")
        elif in_body:
            output.append(f"[{TEXT_PRIMARY}]{escaped}[/]")
        else:
            output.append(escaped)
    return "\n".join(output)


_VISIBLE_PROXY_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "cache-control",
        "connection",
        "content-length",
        "content-type",
        "host",
        "pragma",
        "user-agent",
    }
)


def redact_proxy_url(value: str) -> str:
    """Hide URL credentials, query values, and fragments in proxy history views."""

    try:
        parts = urlsplit(value)
    except ValueError:
        return "[invalid URL hidden]"
    if not parts.scheme or not parts.netloc:
        return "[invalid URL hidden]"
    authority = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme, authority, parts.path, "", ""))


def format_proxy_headers(headers: Mapping[str, str]) -> str:
    """Show only low-risk header values; mask unknown and credential-like headers."""

    visible = {
        name: value if name.casefold() in _VISIBLE_PROXY_HEADERS else "[redacted]"
        for name, value in headers.items()
    }
    return json.dumps(visible, indent=2, sort_keys=True)


def proxy_body_summary(body_b64: str) -> str:
    """Describe captured content without rendering potentially sensitive body bytes."""

    return f"Captured body hidden by default ({len(body_b64)} encoded characters)."
