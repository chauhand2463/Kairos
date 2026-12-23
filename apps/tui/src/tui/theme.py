"""Visual identity, semantic formatters, and animation helpers for the Kairos TUI."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping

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
