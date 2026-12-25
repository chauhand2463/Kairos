"""Visual identity, semantic formatters, and animation helpers for the Kairos TUI."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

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
ORBITAL_GLYPHS: tuple[str, ...] = ("◐", "◓", "◑", "◒")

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


def render_codex_wordmark(
    lines: tuple[str, ...], phase: float, *, reveal: float = 1.0
) -> Text:
    """Render the Kairos wordmark with a Codex-style scanline reveal and gradient shimmer."""

    clamped = max(0.0, min(1.0, reveal))
    if clamped >= 0.999:
        return render_gradient_logo(lines, phase)

    total_rows = max(1, len(lines))
    scan_pos = clamped * total_rows
    active_row = min(total_rows - 1, int(scan_pos))
    palette_len = len(SPLASH_GRADIENT)
    rendered = Text(no_wrap=True)
    for row_idx, line in enumerate(lines):
        if row_idx > 0:
            rendered.append("\n")
        if row_idx < active_row:
            for col_idx, char in enumerate(line):
                if char == " ":
                    rendered.append(char)
                    continue
                stop = int((col_idx * 0.28 + row_idx * 0.55 + phase) % palette_len)
                rendered.append(char, style=f"bold {SPLASH_GRADIENT[stop]}")
        elif row_idx == active_row:
            # Bright leading raster scan beam
            col_limit = max(1, int((scan_pos - active_row + 0.35) * len(line)))
            for col_idx, char in enumerate(line):
                if char == " ":
                    rendered.append(char)
                elif col_idx <= col_limit:
                    rendered.append(char, style=f"bold {TEXT_PRIMARY}")
                else:
                    rendered.append(char, style="#1e293b")
        else:
            rendered.append(line, style="#151d2b")
    return rendered


def render_codex_sigil(frame: int, progress: float, *, compact: bool = False) -> Text:
    """Render an animated orbital lattice emblem that locks in at 100%."""

    clamped = max(0.0, min(1.0, progress))
    ready = clamped >= 0.999
    orbit = ORBITAL_GLYPHS[frame % len(ORBITAL_GLYPHS)]
    spin = SPINNER_FRAMES[frame % len(SPINNER_FRAMES)]
    pulse = PULSE_FRAMES[(frame // 3) % len(PULSE_FRAMES)]
    core_color = COLOR_SUCCESS if ready else ACCENT_CYAN
    ring_color = ACCENT_TEAL if ready else ACCENT_INDIGO

    text = Text(no_wrap=True)
    if compact:
        text.append("┌─ ", style=BORDER_SUBTLE)
        text.append(f"{'✓' if ready else spin} ", style=f"bold {core_color}")
        text.append("◆", style=f"bold {ring_color}")
        text.append(" ─┐", style=BORDER_SUBTLE)
        return text

    top_glow = COLOR_SUCCESS if clamped >= 0.25 else BORDER_SUBTLE
    mid_glow = ACCENT_TEAL if clamped >= 0.5 else BORDER_SUBTLE
    bot_glow = COLOR_SUCCESS if clamped >= 0.75 else BORDER_SUBTLE
    center_glyph = "◆" if ready else pulse

    text.append("╭─── ", style=top_glow)
    text.append(orbit, style=f"bold {ring_color}")
    text.append(" ───╮\n", style=top_glow)
    text.append("│ ", style=mid_glow)
    text.append(spin if not ready else "●", style=f"bold {core_color}")
    text.append("  ", style=TEXT_MUTED)
    text.append(center_glyph, style=f"bold {core_color}")
    text.append("  ", style=TEXT_MUTED)
    text.append(spin if not ready else "●", style=f"bold {core_color}")
    text.append(" │\n", style=mid_glow)
    text.append("╰─── ", style=bot_glow)
    text.append("✓" if ready else orbit, style=f"bold {core_color}")
    text.append(" ───╯", style=bot_glow)
    return text


def render_codex_boot_steps(
    steps: Sequence[str],
    active_idx: int,
    completed_count: int,
    frame: int,
    *,
    compact: bool = False,
) -> str:
    """Render aligned boot checklist lines with animated Braille spinners."""

    label_width = 30 if compact else 38
    spinner = SPINNER_FRAMES[frame % len(SPINNER_FRAMES)]
    lines: list[str] = []
    for idx, raw_label in enumerate(steps):
        label = (
            raw_label
            if len(raw_label) <= label_width
            else f"{raw_label[: label_width - 1]}…"
        )
        padded = f"{label:<{label_width}}"
        if idx < completed_count:
            lines.append(
                f"  [{COLOR_SUCCESS}]✓[/]  [{TEXT_PRIMARY}]{escape(padded)}[/]  "
                f"[bold {COLOR_SUCCESS}]DONE[/]"
            )
        elif idx == active_idx:
            lines.append(
                f"  [bold {ACCENT_CYAN}]{spinner}[/]  [bold {TEXT_PRIMARY}]{escape(padded)}[/]  "
                f"[{ACCENT_TEAL}]INIT[/]"
            )
        else:
            lines.append(
                f"  [{TEXT_MUTED}]·[/]  [{TEXT_MUTED}]{escape(padded)}[/]  "
                f"[{TEXT_MUTED}]WAIT[/]"
            )
    return "\n".join(lines)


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
    """Compact inline budget bar for DataTable cells.

    Safely handles zero, negative, or over-budget values without raising.
    """

    safe_used = max(0, int(used))
    safe_max = max(0, int(maximum))
    safe_width = max(1, int(width))
    if safe_max <= 0:
        text = Text(no_wrap=True)
        text.append("─" * safe_width, style=BORDER_SUBTLE)
        text.append(f" {safe_used}/—", style=TEXT_MUTED)
        return text
    ratio = min(1.0, max(0.0, safe_used / safe_max))
    filled = round(ratio * safe_width)
    if safe_used > 0 and filled == 0:
        filled = 1
    if ratio >= 0.9:
        color = COLOR_DANGER
    elif ratio >= 0.7:
        color = COLOR_WARNING
    else:
        color = ACCENT_CYAN
    text = Text(no_wrap=True)
    text.append("█" * filled, style=color)
    text.append("░" * (safe_width - filled), style=BORDER_SUBTLE)
    text.append(f" {safe_used}/{safe_max}", style=TEXT_SECONDARY)
    return text


def state_text(value: str) -> Text:
    """Color-coded assessment/task/session lifecycle status badge."""

    upper = value.upper()
    if upper in {
        "COMPLETED",
        "COMPLETE",
        "VERIFIED",
        "AUTHENTICATED",
        "PASSED",
        "OK",
        "HEALTHY",
        "SUCCEEDED",
    }:
        return Text(f"● {value}", style=f"bold {COLOR_SUCCESS}")
    if upper in {
        "PREFLIGHT",
        "AUTHORIZED",
        "EXECUTION",
        "RUNNING",
        "IN_PROGRESS",
        "ACTIVE",
        "DISCOVERY",
    }:
        return Text(f"◉ {value}", style=f"bold {ACCENT_TEAL}")
    if upper in {"CREATED", "PENDING", "QUEUED", "WAITING"}:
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
    if upper in {
        "PAUSED",
        "PARTIAL",
        "INCOMPLETE",
        "COMPLETED_WITH_LIMITATIONS",
        "INCONCLUSIVE",
        "DEGRADED",
        "TRUNCATED",
    }:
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


_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-kairos-gateway-token",
        "x-kairos-runner-token",
        "x-kairos-tool-grant",
    }
)
_SENSITIVE_JSON_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "session_token",
        "x-api-key",
        "x-auth-token",
        "private_key",
    }
)


def redact_sensitive_json(value: object) -> object:
    """Recursively redact sensitive keys before displaying JSON payloads in the TUI."""

    if isinstance(value, dict):
        return {
            key: (
                "[REDACTED]"
                if str(key).lower() in _SENSITIVE_JSON_KEYS
                else redact_sensitive_json(val)
            )
            for key, val in value.items()
        }
    if isinstance(value, list):
        return [redact_sensitive_json(item) for item in value]
    return value


def redact_headers(headers: Mapping[str, object]) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive credentials redacted."""

    redacted: dict[str, str] = {}
    for name, value in headers.items():
        if name.strip().lower() in _SENSITIVE_HEADERS:
            redacted[str(name)] = "[REDACTED]"
        else:
            redacted[str(name)] = str(value)
    return redacted


def decode_safe_body_preview(body_b64: str | None, *, max_chars: int = 2000) -> tuple[str, bool]:
    """Decode a base64 HTTP body defensively, redacting JSON secrets and truncating.

    Returns ``(preview_text, was_truncated)``.
    """

    if not body_b64:
        return "", False
    try:
        raw_bytes = base64.b64decode(body_b64, validate=False)
    except Exception:
        return "(unable to decode base64 body)", False
    text = raw_bytes.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(text)
            text = json.dumps(redact_sensitive_json(parsed), indent=2, sort_keys=True, default=str)
        except ValueError:
            pass
    if len(text) > max_chars:
        return text[:max_chars], True
    return text, False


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
            if name.strip().lower() in _SENSITIVE_HEADERS:
                output.append(
                    f"[{ACCENT_INDIGO}]{escape(name)}[/][{TEXT_MUTED}]:[/] "
                    f"[bold {COLOR_WARNING}]\\[REDACTED][/]"
                )
            else:
                output.append(f"[{ACCENT_INDIGO}]{escape(name)}[/][{TEXT_MUTED}]:[/]{escape(rest)}")
        elif in_body:
            output.append(f"[{TEXT_PRIMARY}]{escaped}[/]")
        else:
            output.append(escaped)
    return "\n".join(output)


# ---------------------------------------------------------------------------
# V4 design-system helpers (all dynamic inputs escaped via rich.markup.escape)
# ---------------------------------------------------------------------------
_STEPPER_STAGES: tuple[tuple[str, frozenset[str]], ...] = (
    ("CREATED", frozenset({"CREATED"})),
    ("PREFLIGHT", frozenset({"PREFLIGHT", "AUTHORIZED"})),
    ("DISCOVERY", frozenset({"DISCOVERY", "AUTHENTICATION", "CONTEXT_BUILD", "PLANNING"})),
    ("EXECUTION", frozenset({"EXECUTION", "VALIDATION", "CORRELATION", "REPORTING"})),
    ("COMPLETED", frozenset({"COMPLETED"})),
)


def kv(label: str, value: object, width: int = 16) -> str:
    """Format an aligned key-value metadata row with escaped Rich markup."""

    safe_label = markup(f"{label:<{width}}")
    safe_value = markup("—" if value is None or value == "" else value)
    return f"[{TEXT_MUTED}]{safe_label}[/] [{TEXT_PRIMARY}]{safe_value}[/]"


def sev_badge(severity: str) -> str:
    """Format a semantic severity label with escaped Rich markup."""

    upper = severity.upper()
    colors = {
        "CRITICAL": COLOR_DANGER,
        "HIGH": "#fb923c",
        "MEDIUM": COLOR_WARNING,
        "LOW": ACCENT_BLUE,
        "INFO": TEXT_SECONDARY,
    }
    color = colors.get(upper, TEXT_SECONDARY)
    return f"[bold {color}]{markup(upper or 'UNKNOWN')}[/]"


def status_badge(value: str, *, paused: bool = False) -> str:
    """Format a semantic state/decision/verification label with escaped markup."""

    upper = value.upper()
    if paused:
        return f"[bold {COLOR_WARNING}]◆ {markup(upper)} (PAUSED)[/]"
    if upper in {
        "VERIFIED",
        "VALID",
        "COMPLETED",
        "COMPLETE",
        "GENERATED",
        "ALLOW",
        "SUCCEEDED",
        "ESTABLISHED",
        "OK",
        "HEALTHY",
        "AUTHENTICATED",
        "PASSED",
    }:
        return f"[bold {COLOR_SUCCESS}]● {markup(upper)}[/]"
    if upper in {
        "PREFLIGHT",
        "AUTHORIZED",
        "DISCOVERY",
        "AUTHENTICATION",
        "CONTEXT_BUILD",
        "PLANNING",
        "EXECUTION",
        "VALIDATION",
        "CORRELATION",
        "REPORTING",
        "RUNNING",
        "ACTIVE",
        "IN_PROGRESS",
        "INVESTIGATING",
        "PROBABLE",
    }:
        return f"[bold {ACCENT_TEAL}]◉ {markup(upper)}[/]"
    if upper in {"CREATED", "PENDING", "QUEUED"}:
        return f"[bold {ACCENT_CYAN}]○ {markup(upper)}[/]"
    if upper in {
        "PAUSED",
        "INCOMPLETE",
        "COMPLETED_WITH_LIMITATIONS",
        "PARTIAL_FAILURE",
        "PARTIAL",
        "DETECTED",
        "DEGRADED",
        "TRUNCATED",
    }:
        return f"[bold {COLOR_WARNING}]◆ {markup(upper)}[/]"
    if upper in {
        "DENY",
        "BLOCKED",
        "FAILED",
        "CANCELLED",
        "ERROR",
        "REJECTED",
        "UNAVAILABLE",
        "INVALID",
    }:
        return f"[bold {COLOR_DANGER}]▲ {markup(upper)}[/]"
    return f"[{TEXT_SECONDARY}]{markup(upper or '—')}[/]"


def bar_meter(
    count: int,
    total: int,
    width: int = 16,
    color: str = ACCENT_CYAN,
) -> str:
    """Render a segmented Unicode meter with safe zero/negative clamping."""

    safe_count = max(0, int(count))
    safe_total = max(0, int(total))
    safe_width = max(1, int(width))
    if safe_total <= 0:
        return f"[{BORDER_SUBTLE}]{'━' * safe_width}[/]"
    ratio = min(max(safe_count / safe_total, 0.0), 1.0)
    filled = round(ratio * safe_width)
    if safe_count > 0 and filled == 0:
        filled = 1
    empty = safe_width - filled
    return f"[{color}]{'━' * filled}[/][{BORDER_SUBTLE}]{'━' * empty}[/]"


def lifecycle_stepper(state: str, *, paused: bool = False) -> str:
    """Render a lifecycle stepper grounded in AssessmentState values.

    Never fabricates completion for blocked, failed, cancelled, partial, or
    limitation-bearing states.
    """

    upper = state.upper()
    if upper in {"BLOCKED", "FAILED", "CANCELLED"}:
        return (
            f"[{COLOR_SUCCESS}]● CREATED[/] [{BORDER_SUBTLE}]───[/] "
            f"[bold {COLOR_DANGER}]▲ {markup(upper)}[/] [{BORDER_SUBTLE}]───[/] "
            f"[{TEXT_MUTED}]○ COMPLETED (halted — never reported clean)[/]"
        )
    if upper in {"COMPLETED_WITH_LIMITATIONS", "PARTIAL_FAILURE"}:
        return (
            f"[{COLOR_SUCCESS}]● CREATED[/] [{BORDER_SUBTLE}]───[/] "
            f"[{COLOR_SUCCESS}]● PREFLIGHT[/] [{BORDER_SUBTLE}]───[/] "
            f"[{COLOR_SUCCESS}]● DISCOVERY[/] [{BORDER_SUBTLE}]───[/] "
            f"[{COLOR_SUCCESS}]● EXECUTION[/] [{BORDER_SUBTLE}]───[/] "
            f"[bold {COLOR_WARNING}]◆ {markup(upper)}[/]"
        )

    active_idx = -1
    for idx, (_label, states) in enumerate(_STEPPER_STAGES):
        if upper in states:
            active_idx = idx
            break

    if active_idx == -1:
        return f"[bold {COLOR_WARNING}]◆ {markup(upper or 'UNKNOWN')}[/]"

    parts: list[str] = []
    for idx, (label, _states) in enumerate(_STEPPER_STAGES):
        is_completed = idx < active_idx or (label == "COMPLETED" and upper == "COMPLETED")
        if is_completed:
            parts.append(f"[{COLOR_SUCCESS}]● {label}[/]")
        elif idx == active_idx:
            suffix = f" ({markup(upper)})" if upper != label else ""
            if paused:
                parts.append(f"[bold {COLOR_WARNING}]◆ {label}{suffix} PAUSED[/]")
            else:
                parts.append(f"[bold {ACCENT_CYAN}]◉ {label}{suffix}[/]")
        else:
            parts.append(f"[{TEXT_MUTED}]○ {label}[/]")
    return f" [{BORDER_SUBTLE}]───[/] ".join(parts)


def block_markup(title: str, body: object) -> str:
    """Render a labeled technical content section with escaped Rich markup."""

    return f"[bold {ACCENT_CYAN}]{markup(title)}[/]\n[{TEXT_SECONDARY}]{markup(body)}[/]"


def format_json_preview(payload: object) -> str:
    """Apply safe Rich syntax highlighting to structured JSON data."""

    raw = json.dumps(redact_sensitive_json(payload), indent=2, sort_keys=True, default=str)
    out: list[str] = []
    for line in raw.splitlines():
        if '": ' in line:
            left, right = line.split('": ', 1)
            safe_key = escape(left)
            safe_val = escape(right)
            if re.match(r'^".*",?$', right):
                out.append(f'[{ACCENT_CYAN}]{safe_key}"[/]: [{COLOR_SUCCESS}]{safe_val}[/]')
            elif right.rstrip(",") in {"true", "false", "null"}:
                out.append(f'[{ACCENT_CYAN}]{safe_key}"[/]: [{COLOR_WARNING}]{safe_val}[/]')
            else:
                out.append(f'[{ACCENT_CYAN}]{safe_key}"[/]: [#fb923c]{safe_val}[/]')
        else:
            out.append(f"[{TEXT_SECONDARY}]{escape(line)}[/]")
    return "\n".join(out)


def workspace_header_markup(title: str, subtitle: str, meta: str = "") -> str:
    """Render a compact workspace header with safely escaped markup."""

    head = f"[bold {TEXT_PRIMARY}]{markup(title)}[/]   [{TEXT_SECONDARY}]{markup(subtitle)}[/]"
    if meta:
        head += f"   [bold {ACCENT_TEAL}]· {markup(meta)}[/]"
    return head


# ---------------------------------------------------------------------------
# Burp-style HTTP Evidence Inspector (Pretty / Raw / Hex, always redacted)
# ---------------------------------------------------------------------------
_HTTP_REASON_PHRASES: dict[int, str] = {
    100: "Continue",
    101: "Switching Protocols",
    200: "OK",
    201: "Created",
    202: "Accepted",
    204: "No Content",
    206: "Partial Content",
    301: "Moved Permanently",
    302: "Found",
    304: "Not Modified",
    307: "Temporary Redirect",
    308: "Permanent Redirect",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    413: "Content Too Large",
    415: "Unsupported Media Type",
    422: "Unprocessable Content",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
}


_BINARY_CONTENT_TYPES = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-bzip",
    "application/wasm",
)


@dataclass(slots=True)
class HttpMessageView:
    """Parsed, redacted representation of a captured HTTP request or response."""

    is_response: bool
    method: str | None = None
    url: str | None = None
    status_code: int | None = None
    reason: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    body_bytes: bytes = b""
    body_text: str | None = None
    is_binary: bool = False
    content_type: str | None = None
    body_error: str | None = None
    truncated: bool = False
    parsed_structured: bool = False


def _header_value(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def _looks_binary(data: bytes, content_type: str | None) -> bool:
    if not data:
        return False
    if content_type:
        ct = content_type.split(";", 1)[0].strip().lower()
        if any(ct.startswith(prefix) for prefix in _BINARY_CONTENT_TYPES):
            return True
    if b"\x00" in data[:1024]:
        return True
    sample = data[:512]
    try:
        decoded = sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    non_printable = sum(1 for ch in decoded if ord(ch) < 32 and ch not in "\r\n\t")
    return (non_printable / max(len(decoded), 1)) > 0.15


def _redact_body_bytes(data: bytes, content_type: str | None) -> tuple[bytes, str | None, bool]:
    """Decode and redact JSON bodies; detect binary payloads without exposing raw base64."""

    if not data:
        return b"", None, False
    if _looks_binary(data, content_type):
        return data, None, True
    text = data.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            redacted_text = json.dumps(
                redact_sensitive_json(parsed), indent=2, sort_keys=True, default=str
            )
            return redacted_text.encode("utf-8"), redacted_text, False
        except ValueError:
            pass
    return data, text, False


def _recover_truncated_envelope(inner: str, *, is_response: bool) -> dict[str, object] | None:
    """Best-effort field extraction from a truncated captured JSON message."""

    result: dict[str, object] = {}
    if is_response:
        m_status = re.search(r'"(?:status|status_code)"\s*:\s*(\d{3})', inner)
        if m_status:
            result["status"] = int(m_status.group(1))
    else:
        m_method = re.search(r'"method"\s*:\s*"([^"]+)"', inner)
        m_url = re.search(r'"url"\s*:\s*"([^"]+)"', inner)
        if m_method:
            result["method"] = m_method.group(1)
        if m_url:
            result["url"] = m_url.group(1)
    m_b64 = re.search(r'"body_b64"\s*:\s*"([A-Za-z0-9+/=_-]*)', inner)
    if m_b64:
        b64 = m_b64.group(1)
        usable = len(b64) - (len(b64) % 4)
        if usable > 0:
            result["body_b64"] = b64[:usable]
    m_hdr = re.search(r'"headers"\s*:\s*(\{[^{}]*\})', inner)
    if m_hdr:
        try:
            hdrs = json.loads(m_hdr.group(1))
            if isinstance(hdrs, dict):
                result["headers"] = hdrs
        except ValueError:
            pass
    return result or None


def _build_from_dict(
    payload: Mapping[str, object], *, is_response: bool, truncated: bool
) -> HttpMessageView:
    raw_headers = payload.get("headers")
    headers: dict[str, str] = {}
    if isinstance(raw_headers, Mapping):
        headers = redact_headers({str(k): v for k, v in raw_headers.items()})
    content_type = _header_value(headers, "content-type")

    status_code: int | None = None
    reason: str | None = None
    method: str | None = None
    url: str | None = None

    if is_response:
        raw_status = payload.get("status")
        if raw_status is None:
            raw_status = payload.get("status_code")
        if isinstance(raw_status, int) and 100 <= raw_status <= 599:
            status_code = raw_status
            reason = _HTTP_REASON_PHRASES.get(raw_status)
    else:
        raw_method = payload.get("method")
        raw_url = payload.get("url")
        method = str(raw_method).upper() if raw_method else None
        url = str(raw_url) if raw_url else None

    body_bytes = b""
    body_text: str | None = None
    is_binary = False
    body_error: str | None = None

    raw_b64 = payload.get("body_b64")
    if isinstance(raw_b64, str) and raw_b64:
        try:
            decoded = base64.b64decode(raw_b64, validate=True)
        except Exception:
            body_error = "invalid base64 body"
        else:
            body_bytes, body_text, is_binary = _redact_body_bytes(decoded, content_type)
    elif isinstance(payload.get("body"), str) and payload["body"]:
        raw_body = str(payload["body"]).encode("utf-8", errors="replace")
        body_bytes, body_text, is_binary = _redact_body_bytes(raw_body, content_type)

    return HttpMessageView(
        is_response=is_response,
        method=method,
        url=url,
        status_code=status_code,
        reason=reason,
        headers=headers,
        body_bytes=body_bytes,
        body_text=body_text,
        is_binary=is_binary,
        content_type=content_type,
        body_error=body_error,
        truncated=truncated,
        parsed_structured=True,
    )


def _parse_plain_http(raw: str, *, is_response: bool) -> HttpMessageView:
    lines = raw.splitlines()
    if not lines:
        return HttpMessageView(is_response=is_response)
    first = lines[0].strip()
    status_code: int | None = None
    reason: str | None = None
    method: str | None = None
    url: str | None = None
    body_lines: list[str] = []
    raw_headers: dict[str, str] = {}
    in_body = False

    if is_response and first.startswith("HTTP/"):
        m = re.match(r"^HTTP/\d+(?:\.\d+)?\s+(\d{3})(?:\s+(.*))?$", first)
        if m:
            status_code = int(m.group(1))
            reason = (m.group(2) or "").strip() or None
    elif not is_response:
        parts = first.split(" ", 2)
        if len(parts) >= 2 and parts[0].isupper() and parts[0].isalpha():
            method, url = parts[0], parts[1]

    for line in lines[1:]:
        if not in_body and line == "":
            in_body = True
            continue
        if not in_body and ":" in line:
            k, v = line.split(":", 1)
            raw_headers[k.strip()] = v.strip()
        else:
            in_body = True
            body_lines.append(line)

    headers = redact_headers(raw_headers)
    content_type = _header_value(headers, "content-type")
    body_raw = "\n".join(body_lines).encode("utf-8", errors="replace") if body_lines else b""
    body_bytes, body_text, is_binary = _redact_body_bytes(body_raw, content_type)
    return HttpMessageView(
        is_response=is_response,
        method=method,
        url=url,
        status_code=status_code,
        reason=reason,
        headers=headers,
        body_bytes=body_bytes,
        body_text=body_text,
        is_binary=is_binary,
        content_type=content_type,
        truncated=len(raw) >= 4000,
        parsed_structured=False,
    )


def parse_evidence_http_message(raw_preview: str, *, is_response: bool) -> HttpMessageView:
    """Parse double-encoded, single-encoded, truncated, or plain-text HTTP evidence."""

    if not raw_preview or not raw_preview.strip():
        return HttpMessageView(is_response=is_response)

    truncated = len(raw_preview) >= 4000
    stripped = raw_preview.lstrip()
    if stripped.startswith("{"):
        try:
            outer = json.loads(raw_preview)
        except ValueError:
            # Server preview was likely cut off at 4000 chars inside {"bytes":"..."}
            m_bytes = re.match(r'^\s*\{\s*"bytes"\s*:\s*"(.*)', raw_preview, re.DOTALL)
            if m_bytes:
                unescaped = (
                    m_bytes.group(1).replace('\\"', '"').replace("\\\\", "\\").replace("\\n", "\n")
                )
                recovered = _recover_truncated_envelope(unescaped, is_response=is_response)
                if recovered is not None:
                    return _build_from_dict(recovered, is_response=is_response, truncated=True)
            recovered = _recover_truncated_envelope(raw_preview, is_response=is_response)
            if recovered is not None:
                return _build_from_dict(recovered, is_response=is_response, truncated=True)
        else:
            if isinstance(outer, dict):
                if isinstance(outer.get("bytes"), str):
                    inner_str = outer["bytes"]
                    try:
                        inner = json.loads(inner_str)
                    except ValueError:
                        recovered = _recover_truncated_envelope(inner_str, is_response=is_response)
                        if recovered is not None:
                            return _build_from_dict(
                                recovered, is_response=is_response, truncated=True
                            )
                    else:
                        if isinstance(inner, dict):
                            return _build_from_dict(
                                inner, is_response=is_response, truncated=truncated
                            )
                if any(
                    k in outer for k in ("body_b64", "headers", "method", "status", "status_code")
                ):
                    return _build_from_dict(outer, is_response=is_response, truncated=truncated)

    return _parse_plain_http(raw_preview, is_response=is_response)


def _start_line(view: HttpMessageView) -> str:
    if view.is_response:
        if view.status_code is not None:
            suffix = f" {view.reason}" if view.reason else ""
            return f"HTTP/1.1 {view.status_code}{suffix}"
        return ""
    if view.method and view.url:
        return f"{view.method} {view.url} HTTP/1.1"
    if view.method:
        return view.method
    return ""


def _serialize_raw_http(view: HttpMessageView) -> tuple[str, bytes]:
    lines: list[str] = []
    first = _start_line(view)
    if first:
        lines.append(first)
    for k, v in view.headers.items():
        lines.append(f"{k}: {v}")
    head_text = "\r\n".join(lines)
    head_bytes = (head_text + "\r\n\r\n").encode("utf-8", errors="replace") if head_text else b""
    if view.body_error:
        body_display = f"[{view.body_error}]"
        return (
            f"{head_text}\r\n\r\n{body_display}" if head_text else body_display,
            head_bytes + body_display.encode("utf-8"),
        )
    if view.is_binary:
        ct = view.content_type or "application/octet-stream"
        placeholder = f"[binary content: {ct}, {len(view.body_bytes)} bytes]"
        return (
            f"{head_text}\r\n\r\n{placeholder}" if head_text else placeholder,
            head_bytes + view.body_bytes,
        )
    body_text = view.body_text or ""
    if head_text:
        return (
            f"{head_text}\r\n\r\n{body_text}",
            head_bytes + body_text.encode("utf-8", errors="replace"),
        )
    return body_text, view.body_bytes


def format_hex_dump(data: bytes, *, max_bytes: int = 1024) -> str:
    """Format bytes as a bounded side-by-side hexadecimal and ASCII dump."""

    if not data:
        return "(empty)"
    truncated = len(data) > max_bytes
    chunk = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(chunk), 16):
        row = chunk[offset : offset + 16]
        left = " ".join(f"{b:02x}" for b in row[:8])
        right = " ".join(f"{b:02x}" for b in row[8:])
        hex_col = f"{left:<23}  {right:<23}"
        ascii_col = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{offset:08x}  {hex_col}  |{ascii_col}|")
    if truncated:
        lines.append(f"… truncated at {max_bytes} of {len(data)} bytes")
    return "\n".join(lines)


def _format_html_readable(text: str) -> str:
    """Add gentle line breaks between adjacent HTML tags for minified pages."""

    if "\n" not in text and "><" in text:
        return text.replace("><", ">\n<")
    return text


def render_evidence_http(
    raw_preview: str,
    *,
    mode: str = "pretty",
    is_response: bool = False,
    max_chars: int = 4000,
    max_hex_bytes: int = 1024,
) -> str:
    """Render captured HTTP evidence in Pretty, Raw, or Hex mode (always redacted)."""

    if not raw_preview or not raw_preview.strip():
        return f"[{TEXT_MUTED}](empty)[/]"

    view = parse_evidence_http_message(raw_preview, is_response=is_response)
    normalized_mode = mode.lower()
    trunc_note = (
        f"\n[{COLOR_WARNING}]… preview truncated at server/display limit[/]"
        if view.truncated
        else ""
    )

    if normalized_mode == "raw":
        raw_text, _ = _serialize_raw_http(view)
        body_truncated = len(raw_text) > max_chars
        shown = raw_text[:max_chars]
        note = (
            f"\n[{COLOR_WARNING}]… truncated at {max_chars} chars[/]"
            if body_truncated
            else trunc_note
        )
        return f"[{TEXT_PRIMARY}]{escape(shown)}[/]{note}"

    if normalized_mode == "hex":
        _, raw_bytes = _serialize_raw_http(view)
        return f"[{TEXT_SECONDARY}]{escape(format_hex_dump(raw_bytes, max_bytes=max_hex_bytes))}[/]"

    # Pretty mode
    out: list[str] = []
    first = _start_line(view)
    if first:
        if view.is_response and view.status_code is not None:
            color = COLOR_SUCCESS
            if view.status_code >= 400:
                color = COLOR_DANGER
            elif view.status_code >= 300:
                color = COLOR_WARNING
            out.append(f"[bold {color}]{escape(first)}[/]")
        else:
            out.append(f"[bold {ACCENT_CYAN}]{escape(first)}[/]")

    for k, v in view.headers.items():
        if k.strip().lower() in _SENSITIVE_HEADERS:
            out.append(
                f"[{ACCENT_INDIGO}]{escape(k)}[/][{TEXT_MUTED}]:[/] [bold {COLOR_WARNING}]\\[REDACTED][/]"
            )
        else:
            out.append(f"[{ACCENT_INDIGO}]{escape(k)}[/][{TEXT_MUTED}]:[/] {escape(v)}")

    meta_parts: list[str] = []
    if view.content_type:
        meta_parts.append(f"Content-Type: {view.content_type}")
    if view.body_bytes:
        meta_parts.append(f"Body: {len(view.body_bytes)} bytes")
    if view.is_response and meta_parts:
        out.append(f"[{TEXT_MUTED}]{escape(' · '.join(meta_parts))}[/]")

    if view.body_error:
        out.append("")
        out.append(f"[bold {COLOR_WARNING}]▲ {escape(view.body_error)}[/]")
        return "\n".join(out) + trunc_note

    if view.is_binary:
        ct = view.content_type or "application/octet-stream"
        out.append("")
        out.append(
            f"[bold {COLOR_WARNING}]◆ BINARY CONTENT[/]  "
            f"[{TEXT_SECONDARY}]{escape(ct)} · {len(view.body_bytes)} bytes · "
            f"switch to Hex view to inspect bytes[/]"
        )
        return "\n".join(out) + trunc_note

    if not view.body_text:
        if view.headers or first:
            out.append("")
            out.append(f"[{TEXT_MUTED}](empty body)[/]")
        return "\n".join(out) + trunc_note

    out.append("")
    body_text = view.body_text
    ct_low = (view.content_type or "").lower()
    if "json" in ct_low or body_text.lstrip().startswith(("{", "[")):
        try:
            rendered_body = format_json_preview(json.loads(body_text))
        except ValueError:
            rendered_body = f"[{TEXT_PRIMARY}]{escape(body_text[:max_chars])}[/]"
    elif "html" in ct_low or body_text.lstrip().lower().startswith(("<!doctype", "<html")):
        formatted_html = _format_html_readable(body_text)
        rendered_body = f"[{TEXT_PRIMARY}]{escape(formatted_html[:max_chars])}[/]"
    else:
        rendered_body = f"[{TEXT_PRIMARY}]{escape(body_text[:max_chars])}[/]"

    out.append(rendered_body)
    if len(body_text) > max_chars:
        out.append(f"[{COLOR_WARNING}]… body truncated at {max_chars} chars[/]")
    elif trunc_note:
        out.append(trunc_note.lstrip("\n"))
    return "\n".join(out)
