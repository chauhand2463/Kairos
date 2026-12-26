"""Animated splash and responsive modal screens for the Kairos TUI."""

from __future__ import annotations

import asyncio
import ipaddress
import json
from collections.abc import Sequence
from typing import Any, ClassVar
from urllib.parse import urlsplit

import httpx
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Center, Horizontal, Middle, Vertical, VerticalScroll
from textual.css.scalar import ScalarOffset
from textual.events import Click, Resize
from textual.screen import ModalScreen
from textual.timer import Timer
from textual.widgets import Button, Checkbox, DataTable, Input, Label, Static

from contracts.api_models import ProbeActionRequest
from contracts.enums import Decision
from contracts.proxy import ProxyExchange
from contracts.validation import is_private_hostname
from tui.client import HttpKairosClient
from tui.theme import (
    ACCENT_CYAN,
    ACCENT_TEAL,
    COLOR_DANGER,
    COLOR_SUCCESS,
    COLOR_WARNING,
    LOGO_COMPACT,
    LOGO_FULL,
    SPINNER_FRAMES,
    SPLASH_STAGES,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    decode_safe_body_preview,
    markup,
    redact_headers,
    render_gradient_logo,
    render_progress_bar,
    short_timestamp,
)


def expected_hostname(origins: Sequence[str]) -> str:
    """Pick the first explicit in-scope hostname the operator must type."""

    for origin in origins:
        if "*" in origin:
            continue
        host = urlsplit(origin).hostname
        if host:
            return host
    return ""


def normalize_origin(value: str) -> str:
    """Turn a typed host into the explicit scheme://host:port the contract requires.

    Bare hosts default to HTTPS/443. Anything with a path, query, fragment or
    credentials is returned unchanged so the contract rejects it with a clear error.
    """

    value = value.strip()
    if not value:
        return value
    candidate = value if "://" in value else f"https://{value}"
    try:
        parts = urlsplit(candidate)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return value
    if scheme not in {"http", "https"} or not host:
        return value
    if parts.username is not None or parts.password is not None:
        return value
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return value
    if port is None:
        port = 443 if scheme == "https" else 80
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}"


def normalize_domain_input(value: str) -> str:
    """Turn a typed host or pasted http(s) URL into the hostname used for mapping."""

    text = value.strip()
    if not text:
        return ""
    candidate = text if "://" in text else f"https://{text}"
    try:
        parts = urlsplit(candidate)
        _ = parts.port
    except ValueError:
        return text
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return text
    if parts.username is not None or parts.password is not None:
        return text
    return parts.hostname.lower().removesuffix(".")


# ``lab-net`` in docker-compose.dev.yml; the API refuses a LAB range outside it.
LAB_NETWORK = "172.23.0.0/16"


def lab_mode_problem(origin: str, kind: str) -> str | None:
    """Say why LAB mode cannot use an origin that ``classify_target_origin`` rated."""

    if kind != "PUBLIC" or is_private_hostname(urlsplit(origin).hostname or ""):
        return None
    return "LAB mode only accepts lab targets; choose REAL WORLD and give proof of permission"


def classify_target_origin(
    origin: str,
    *,
    allow_private_ranges: bool = False,
    allowed_private_cidrs: Sequence[str] = (),
) -> tuple[str, str]:
    """Classify a normalized target origin for operator feedback in the TUI.

    Returns ``(kind, message)`` where ``kind`` is one of ``EMPTY``, ``INVALID``,
    ``BLOCKED``, ``PRIVATE_ALLOWED``, ``PRIVATE_NEEDS_OPT_IN``, ``DOCKER_SERVICE``,
    or ``PUBLIC``. This mirrors the contract/policy rules without importing
    backend internals; the API and egress proxy remain the authoritative gates.
    """

    value = origin.strip()
    if not value:
        return "EMPTY", "enter a target origin (e.g. http://crapi-web:80 or https://example.com)"
    if any(ch in value for ch in ("\r", "\n", "\t", " ")):
        return "INVALID", "target origin must not contain whitespace"
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "INVALID", "target origin is not a valid URL or port"
    if scheme not in {"http", "https"} or not host:
        return "INVALID", "use http:// or https:// with a valid hostname or IP"
    if parts.username is not None or parts.password is not None:
        return "INVALID", "target origin must not contain embedded credentials"
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return "INVALID", "put paths in 'Allowed path'; omit query/fragment from origin"
    if port is None or not 1 <= port <= 65535:
        return "INVALID", "target port must be between 1 and 65535"

    if host == "localhost" or host.endswith(".localhost"):
        return (
            "BLOCKED",
            "loopback hostnames are denied by policy; inside Docker use a service name "
            "(e.g. http://crapi-web:80, http://juice-shop:3000, http://aegis-shop:8000)",
        )

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        candidates = [ip]
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            candidates.append(ip.ipv4_mapped)
        if any(
            c.is_loopback or c.is_link_local or c.is_multicast or c.is_unspecified or c.is_reserved
            for c in candidates
        ):
            return (
                "BLOCKED",
                "loopback, link-local, metadata, multicast, or reserved IPs are always blocked "
                "by policy (127.0.0.1 inside Docker is the API container, not the host)",
            )
        if ip.is_global:
            return "PUBLIC", "public external IP origin (explicit authorization required)"
        if allow_private_ranges and allowed_private_cidrs:
            for cidr in allowed_private_cidrs:
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                cand = (
                    ip.ipv4_mapped
                    if isinstance(ip, ipaddress.IPv6Address)
                    and ip.ipv4_mapped is not None
                    and net.version == 4
                    else ip
                )
                if cand.version == net.version and cand in net:
                    return "PRIVATE_ALLOWED", f"private lab IP allowed by {cidr}"
        return (
            "PRIVATE_NEEDS_OPT_IN",
            "private IP requires 'Allow private lab ranges' with a matching CIDR",
        )

    if "*" in host:
        return "PUBLIC", "wildcard origin (requires explicit allow_wildcard_origins=true)"
    if "." not in host:
        if allow_private_ranges and allowed_private_cidrs:
            return (
                "DOCKER_SERVICE",
                f"Docker/internal hostname; private range enabled ({', '.join(allowed_private_cidrs)})",
            )
        return (
            "PRIVATE_NEEDS_OPT_IN",
            "single-label Docker hostname typically resolves to a private range — enable "
            f"'Allow private lab ranges' (e.g. {LAB_NETWORK})",
        )
    return "PUBLIC", "public external hostname (explicit authorization required)"


def sync_screen_classes(screen: ModalScreen[Any], width: int, height: int) -> None:
    """Apply responsive breakpoint classes to a modal screen."""

    screen.set_class(width < 100, "-compact")
    screen.set_class(100 <= width < 132, "-normal")
    screen.set_class(width >= 132, "-wide")
    screen.set_class(height < 30, "-short")


def _animate_modal_in(dialog: Vertical) -> None:
    """Subtle, snappy modal fade and lift entrance."""

    dialog.styles.opacity = 0.0
    dialog.styles.offset = ScalarOffset.from_offset((0, 1))
    dialog.styles.animate("opacity", value=1.0, duration=0.18, easing="out_cubic")

    def _settle() -> None:
        if dialog.is_mounted:
            dialog.styles.offset = ScalarOffset.from_offset((0, 0))

    dialog.set_timer(0.06, _settle)


def _animate_shake(dialog: Vertical) -> None:
    """Quick horizontal shake feedback on invalid confirmation input."""

    for idx, dx in enumerate((2, -2, 1, -1, 0), start=1):

        def _shift(amount: int = dx) -> None:
            if dialog.is_mounted:
                dialog.styles.offset = ScalarOffset.from_offset((amount, 0))

        dialog.set_timer(idx * 0.045, _shift)


class KairosSplash(ModalScreen[None]):
    """Animated entry branding screen with gradient shimmer and eased progress."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("space", "skip", "Skip", show=True),
        Binding("escape", "skip", "Skip", show=False),
        Binding("enter", "skip", "Skip", show=False),
    ]

    _DURATION = 1.9
    _TICK = 0.05

    def __init__(self) -> None:
        super().__init__()
        self._elapsed = 0.0
        self._phase = 0.0
        self._frame = 0
        self._dismissing = False
        self._dismissed = False
        self._anim_timer: Timer | None = None
        self._settle_timer: Timer | None = None
        self._compact_logo = False

    def compose(self) -> ComposeResult:
        with Middle(), Center(), Vertical(id="splash-container"):
            yield Static(render_gradient_logo(LOGO_FULL, 0.0), id="splash-title")
            yield Static(
                f"[bold {TEXT_SECONDARY}]BLACK-BOX SECURITY ASSESSMENT SHELL[/]\n"
                f"[{TEXT_MUTED}]evidence-driven  ·  policy-controlled  ·  api-isolated[/]",
                id="splash-subtitle",
            )
            yield Static(render_progress_bar(0.0, width=38, show_percent=True), id="splash-bar")
            yield Static(
                f"[{ACCENT_TEAL}]{SPINNER_FRAMES[0]}[/] [{TEXT_SECONDARY}]Initializing…[/]",
                id="splash-status",
            )
            yield Static(
                f"[{TEXT_MUTED}]Press [bold {ACCENT_CYAN}]Space[/] or click to skip[/]",
                id="splash-hint",
            )

    def on_mount(self) -> None:
        self._compact_logo = self.app.size.width < 58
        container = self.query_one("#splash-container", Vertical)
        container.styles.opacity = 0.0
        container.styles.offset = ScalarOffset.from_offset((0, 1))
        container.styles.animate("opacity", value=1.0, duration=0.28, easing="out_cubic")

        def _settle() -> None:
            if container.is_mounted:
                container.styles.offset = ScalarOffset.from_offset((0, 0))

        self._settle_timer = self.set_timer(0.08, _settle)
        self._render_frame()
        self._anim_timer = self.set_interval(self._TICK, self._tick)

    def on_unmount(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        if self._settle_timer is not None:
            self._settle_timer.stop()
            self._settle_timer = None

    def on_resize(self, event: Resize) -> None:
        self._compact_logo = event.size.width < 58
        self._render_frame()

    def _tick(self) -> None:
        if self._dismissing:
            return
        self._elapsed += self._TICK
        self._phase += 0.55
        self._frame += 1
        self._render_frame()
        if self._elapsed >= self._DURATION:
            self._begin_dismiss()

    def _render_frame(self) -> None:
        if not self.is_mounted:
            return
        logo_lines = LOGO_COMPACT if self._compact_logo else LOGO_FULL
        bar_width = 24 if self._compact_logo else 40
        linear = min(1.0, self._elapsed / self._DURATION)
        # Smooth ease-out cubic progress feel
        eased = 1.0 - (1.0 - linear) ** 3
        pct = round(eased * 100)

        stage_label = SPLASH_STAGES[-1][1]
        for threshold, label in SPLASH_STAGES:
            if pct <= threshold:
                stage_label = label
                break

        spinner = (
            f"[{COLOR_SUCCESS}]✓[/]"
            if pct >= 100
            else f"[{ACCENT_TEAL}]{SPINNER_FRAMES[self._frame % len(SPINNER_FRAMES)]}[/]"
        )

        self.query_one("#splash-title", Static).update(
            render_gradient_logo(logo_lines, self._phase)
        )
        self.query_one("#splash-bar", Static).update(
            render_progress_bar(eased, width=bar_width, show_percent=True)
        )
        self.query_one("#splash-status", Static).update(
            f"{spinner} [{TEXT_SECONDARY}]{stage_label}[/]"
        )

    def _safe_dismiss(self) -> None:
        if self._dismissed:
            return
        self._dismissed = True
        if self.is_mounted:
            self.dismiss(None)

    def _begin_dismiss(self) -> None:
        if self._dismissing or self._dismissed:
            return
        self._dismissing = True
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        if not self.is_mounted:
            return
        container = self.query_one("#splash-container", Vertical)
        container.styles.animate(
            "opacity",
            value=0.0,
            duration=0.18,
            easing="in_quad",
            on_complete=self._safe_dismiss,
        )

    def on_click(self, _event: Click) -> None:
        self.action_skip()

    def action_skip(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        self._dismissing = True
        self._safe_dismiss()


class ConfirmStartScreen(ModalScreen[bool]):
    """Typed hostname confirmation before an assessment is started."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "cancel", "Cancel", show=True),
    ]

    def __init__(
        self,
        assessment_name: str,
        origins: Sequence[str],
        *,
        permission: Sequence[tuple[str, str]] = (),
        warning: str | None = None,
    ) -> None:
        super().__init__()
        self._assessment_name = assessment_name
        self._warning = warning
        self._permission = tuple(permission)
        self._origins = list(origins)
        self._expected = expected_hostname(self._origins)

    def compose(self) -> ComposeResult:
        origins = ", ".join(self._origins) or "(no origins)"
        with Middle(), Center(), Vertical(id="confirm-start-dialog", classes="modal-dialog"):
            yield Static(
                f"[bold {COLOR_DANGER}]▲ CONFIRM START TARGET[/]",
                classes="modal-title",
            )
            facts = [("Assessment", self._assessment_name), ("Origins", origins), *self._permission]
            # Long texts scroll here, so the hostname field and buttons stay on the screen.
            with VerticalScroll(id="confirm-details"):
                yield Static(
                    "\n".join(
                        f"[{TEXT_SECONDARY}]{markup(label)}:[/] {markup(value)}"
                        for label, value in facts
                    ),
                    id="confirm-permission",
                    classes="modal-meta",
                )
                if self._warning:
                    yield Static(self._warning, id="confirm-warning", classes="modal-copy")
                yield Static(
                    "Type the exact authorized hostname before starting this assessment. "
                    "The TUI never contacts a target directly.",
                    classes="modal-copy",
                )
            yield Label("Authorized hostname", classes="field-label")
            yield Input(id="confirm-hostname", placeholder=self._expected)
            yield Static(
                f"[{TEXT_SECONDARY}]Expected hostname:[/] [bold]{markup(self._expected)}[/]",
                classes="footnote",
                id="confirm-hostname-note",
            )
            yield Static("", id="confirm-match-indicator")
            with Horizontal(classes="modal-actions"):
                yield Button("Cancel", id="confirm-cancel")
                yield Button("Start assessment", id="confirm-start", variant="error")

    def on_mount(self) -> None:
        sync_screen_classes(self, self.app.size.width, self.app.size.height)
        _animate_modal_in(self.query_one("#confirm-start-dialog", Vertical))
        self.query_one("#confirm-hostname", Input).focus()

    def on_resize(self, event: Resize) -> None:
        sync_screen_classes(self, event.size.width, event.size.height)

    @on(Input.Changed, "#confirm-hostname")
    def _on_input_changed(self, event: Input.Changed) -> None:
        typed = event.value.strip().lower()
        expected = self._expected.lower()
        indicator = self.query_one("#confirm-match-indicator", Static)
        if not typed:
            indicator.update("")
        elif expected and typed == expected:
            indicator.update(f"[bold {COLOR_SUCCESS}]✓ Hostname matches — ready to start[/]")
        elif expected and expected.startswith(typed):
            indicator.update(f"[{ACCENT_CYAN}]… Keep typing ({len(typed)}/{len(expected)})[/]")
        else:
            indicator.update(f"[{COLOR_DANGER}]✕ Hostname does not match expected target[/]")

    @on(Button.Pressed, "#confirm-cancel")
    def _cancel(self) -> None:
        self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#confirm-start")
    def _confirm(self) -> None:
        typed = self.query_one("#confirm-hostname", Input).value.strip().lower()
        expected = self._expected.lower()
        if expected and typed == expected:
            self.dismiss(True)
            return
        _animate_shake(self.query_one("#confirm-start-dialog", Vertical))
        self.notify(
            f"Type the exact authorized hostname ({self._expected or 'unavailable'}) to start.",
            severity="error",
            markup=False,
        )

    @on(Input.Submitted, "#confirm-hostname")
    def _submitted(self) -> None:
        self._confirm()


class RevokeReasonScreen(ModalScreen[str | None]):
    """Ask for a revocation reason; empty input aborts the revoke."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "cancel", "Cancel", show=True),
    ]

    def compose(self) -> ComposeResult:
        with Middle(), Center(), Vertical(id="revoke-dialog", classes="modal-dialog"):
            yield Static(
                f"[bold {COLOR_DANGER}]▲ REVOKE ENGAGEMENT[/]",
                classes="modal-title",
            )
            yield Static(
                "Revocation is terminal: workers lose authorization immediately and the "
                "assessment cannot be resumed.",
                classes="modal-copy",
            )
            yield Label("Reason", classes="field-label")
            yield Input(id="revoke-reason", placeholder="e.g. authorization withdrawn by program")
            with Horizontal(classes="modal-actions"):
                yield Button("Cancel", id="revoke-cancel")
                yield Button("Revoke", id="revoke-submit", variant="error")

    def on_mount(self) -> None:
        sync_screen_classes(self, self.app.size.width, self.app.size.height)
        _animate_modal_in(self.query_one("#revoke-dialog", Vertical))
        self.query_one("#revoke-reason", Input).focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#revoke-cancel")
    def _cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#revoke-submit")
    def _submit(self) -> None:
        reason = self.query_one("#revoke-reason", Input).value.strip()
        if not reason:
            self.notify("A reason is required to revoke.", severity="warning", markup=False)
            return
        self.dismiss(reason)

    @on(Input.Submitted, "#revoke-reason")
    def _submitted(self) -> None:
        reason = self.query_one("#revoke-reason", Input).value.strip()
        if reason:
            self.dismiss(reason)


class PolicyCheckScreen(ModalScreen[ProbeActionRequest | None]):
    """Dry-run policy check; the operator may propose an out-of-scope target."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "cancel", "Cancel", show=True),
    ]

    def __init__(self, origin: str, path: str) -> None:
        super().__init__()
        self._origin = origin
        self._path = path

    def compose(self) -> ComposeResult:
        with Middle(), Center(), Vertical(id="policy-check-dialog", classes="modal-dialog"):
            yield Static(
                f"[bold {ACCENT_CYAN}]◈ POLICY CHECK · DRY RUN[/]",
                classes="modal-title",
            )
            yield Static(
                "Evaluate a proposed action against the recorded engagement rules. "
                "The API records the decision in the audit log; nothing is executed.",
                classes="modal-copy",
            )
            yield Label("Origin", classes="field-label")
            yield Input(
                id="policy-origin", value=self._origin, placeholder="https://target.example:443"
            )
            yield Label("Path", classes="field-label")
            yield Input(id="policy-path", value=self._path, placeholder="/")
            with Horizontal(classes="modal-actions"):
                yield Button("Cancel", id="policy-cancel")
                yield Button("Evaluate", id="policy-submit", variant="primary")

    def on_mount(self) -> None:
        sync_screen_classes(self, self.app.size.width, self.app.size.height)
        _animate_modal_in(self.query_one("#policy-check-dialog", Vertical))
        self.query_one("#policy-origin", Input).focus()

    def on_resize(self, event: Resize) -> None:
        sync_screen_classes(self, event.size.width, event.size.height)

    @on(Button.Pressed, "#policy-cancel")
    def _cancel(self) -> None:
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#policy-submit")
    def _submit(self) -> None:
        origin = self.query_one("#policy-origin", Input).value.strip()
        path = self.query_one("#policy-path", Input).value.strip() or "/"
        try:
            request = ProbeActionRequest(origin=origin, path=path)
        except ValueError as exc:
            _animate_shake(self.query_one("#policy-check-dialog", Vertical))
            self.notify(str(exc), severity="error", markup=False)
            return
        self.dismiss(request)

    @on(Input.Submitted)
    def _submitted(self) -> None:
        self._submit()


class DetailScreen(ModalScreen[None]):
    """Scrollable read-only view of one selected contract record."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "close", "Close", show=True),
        Binding("q", "close", "Close", show=False),
    ]

    def __init__(
        self,
        title: str,
        fields: Sequence[tuple[str, object]],
        subtitle: str | None = None,
    ) -> None:
        super().__init__()
        self._title = title
        self._subtitle = subtitle
        self._fields = [(label, "—" if value is None else str(value)) for label, value in fields]

    def compose(self) -> ComposeResult:
        with Middle(), Center(), Vertical(id="detail-dialog", classes="modal-dialog"):
            yield Static(f"[bold {ACCENT_CYAN}]{markup(self._title)}[/]", classes="modal-title")
            if self._subtitle:
                yield Static(
                    f"[{TEXT_SECONDARY}]{markup(self._subtitle)}[/]",
                    classes="modal-copy",
                )
            with VerticalScroll(id="detail-body"):
                for label, value in self._fields:
                    yield Static(markup(label), classes="detail-label")
                    yield Static(markup(value) or "—", classes="detail-value")
            with Horizontal(classes="modal-actions"):
                yield Button("Close", id="detail-close", variant="primary")

    def on_mount(self) -> None:
        sync_screen_classes(self, self.app.size.width, self.app.size.height)
        _animate_modal_in(self.query_one("#detail-dialog", Vertical))
        self.query_one("#detail-close", Button).focus()

    def on_resize(self, event: Resize) -> None:
        sync_screen_classes(self, event.size.width, event.size.height)

    @on(Button.Pressed, "#detail-close")
    def _close_button(self) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class ProxyTrafficScreen(ModalScreen[None]):
    """Burp Suite-style HTTP history: every exchange captured by the egress proxy."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "close", "Close", show=True),
        Binding("q", "close", "Close", show=False),
        Binding("enter", "inspect", "Inspect", show=False),
        Binding("r", "refresh", "Refresh", show=True),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._traffic: list[ProxyExchange] = []

    def compose(self) -> ComposeResult:
        with Middle(), Center(), Vertical(id="proxy-traffic-dialog", classes="modal-dialog"):
            yield Static(
                f"[bold {ACCENT_TEAL}]◈ PROXY TRAFFIC · HTTP HISTORY[/]",
                classes="modal-title",
            )
            yield Static(
                "Every request/response captured by the egress proxy. "
                "Press Enter on a row to inspect full request and response details.",
                classes="modal-copy",
            )
            yield Static(id="proxy-traffic-note", classes="footnote")
            yield DataTable(
                id="proxy-traffic-table",
                classes="status-table tall-table",
                cursor_type="row",
            )
            with Horizontal(classes="modal-actions"):
                yield Button("Close", id="proxy-traffic-close", variant="primary")
                yield Button("Refresh", id="proxy-traffic-refresh")

    def on_mount(self) -> None:
        sync_screen_classes(self, self.app.size.width, self.app.size.height)
        _animate_modal_in(self.query_one("#proxy-traffic-dialog", Vertical))
        self._load_traffic()
        self.query_one("#proxy-traffic-close", Button).focus()

    def on_resize(self, event: Resize) -> None:
        sync_screen_classes(self, event.size.width, event.size.height)

    def action_refresh(self) -> None:
        self._load_traffic()

    def action_close(self) -> None:
        self.dismiss(None)

    def action_inspect(self) -> None:
        table = self.query_one("#proxy-traffic-table", DataTable)
        row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
        if row_key is None:
            return
        exchange_id = str(row_key.value)
        exchange = next((e for e in self._traffic if e.exchange_id == exchange_id), None)
        if exchange is None:
            self.notify("Exchange not found; refresh first.", severity="warning")
            return
        self._open_exchange_detail(exchange)

    def _load_traffic(self) -> None:
        try:
            result = self.app._client.list_proxy_traffic()  # type: ignore[attr-defined]
        except Exception:
            self.query_one("#proxy-traffic-note", Static).update(
                f"[{COLOR_DANGER}]▲ Proxy traffic unavailable[/]"
            )
            self.query_one("#proxy-traffic-table", DataTable).clear(columns=True)
            self.notify(
                "Proxy traffic is unavailable. Check that the API and egress proxy are running.",
                severity="warning",
            )
            return
        self._traffic = list(reversed(result.items))
        table = self.query_one("#proxy-traffic-table", DataTable)
        table.clear(columns=True)
        table.add_columns("Time", "Method", "URL", "Status", "Assessment", "Decision", "Error")
        for entry in self._traffic:
            time_str = short_timestamp(entry.created_at.isoformat())
            status_str = str(entry.status_code or "—")
            decision_color = COLOR_SUCCESS if entry.decision == Decision.ALLOW else COLOR_DANGER
            error_str = entry.error_code or "—"
            table.add_row(
                Text(time_str, style=TEXT_SECONDARY),
                Text(entry.method, style=ACCENT_CYAN),
                Text(entry.url, style=TEXT_PRIMARY, no_wrap=False),
                Text(status_str, style=TEXT_SECONDARY),
                Text(entry.assessment_id[:16], style=TEXT_MUTED),
                Text(entry.decision.value, style=decision_color),
                Text(error_str, style=COLOR_DANGER if entry.error_code else TEXT_MUTED),
                key=entry.exchange_id,
            )
        self.query_one("#proxy-traffic-note", Static).update(
            f"[{TEXT_MUTED}]{len(self._traffic)} exchange(s) captured · "
            f"[bold {ACCENT_TEAL}]enter[/] inspect · [bold {ACCENT_TEAL}]r[/] refresh[/]"
        )

    def _open_exchange_detail(self, exchange: ProxyExchange) -> None:
        fields: list[tuple[str, object]] = [
            ("Exchange ID", exchange.exchange_id),
            ("Assessment", exchange.assessment_id),
            ("Action", exchange.action_id or "—"),
            ("Method", exchange.method),
            ("URL", exchange.url),
            ("Status Code", exchange.status_code or "—"),
            ("Decision", exchange.decision.value),
            ("Error Code", exchange.error_code or "—"),
            ("Resolved IPs", ", ".join(exchange.resolved_ips) or "—"),
            ("Created At", short_timestamp(exchange.created_at.isoformat())),
        ]
        if exchange.request_headers:
            fields.append(
                (
                    "Request Headers (redacted)",
                    json.dumps(redact_headers(exchange.request_headers), indent=2),
                )
            )
        if exchange.request_body_b64:
            req_body, req_trunc = decode_safe_body_preview(exchange.request_body_b64)
            label = "Request Body (redacted, truncated)" if req_trunc else "Request Body (redacted)"
            fields.append((label, req_body))
        if exchange.response_headers:
            fields.append(
                (
                    "Response Headers (redacted)",
                    json.dumps(redact_headers(exchange.response_headers), indent=2),
                )
            )
        if exchange.response_body_b64:
            res_body, res_trunc = decode_safe_body_preview(exchange.response_body_b64)
            label = (
                "Response Body (redacted, truncated)" if res_trunc else "Response Body (redacted)"
            )
            fields.append((label, res_body))
        self.app.push_screen(
            DetailScreen(
                f"Proxy Exchange {exchange.exchange_id[:12]}",
                fields,
                subtitle="captured by egress proxy · integrity not verified (raw proxy log)",
            )
        )

    @on(Button.Pressed, "#proxy-traffic-close")
    def _close(self) -> None:
        self.dismiss(None)

    @on(DataTable.RowSelected, "#proxy-traffic-table")
    def _on_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None:
            return
        exchange_id = str(event.row_key.value)
        exchange = next((e for e in self._traffic if e.exchange_id == exchange_id), None)
        if exchange is not None:
            self._open_exchange_detail(exchange)


_MODEL_PRESETS: tuple[tuple[str, str, str, str, str], ...] = (
    ("openai", "OpenAI", "openai_compatible", "https://api.openai.com/v1", "gpt-4o-mini"),
    (
        "anthropic",
        "Anthropic",
        "anthropic_native",
        "https://api.anthropic.com/v1",
        "claude-sonnet-4-5",
    ),
    (
        "gemini",
        "Gemini",
        "gemini_native",
        "https://generativelanguage.googleapis.com/v1beta",
        "gemini-2.5-flash",
    ),
    ("deepseek", "DeepSeek", "openai_compatible", "https://api.deepseek.com/v1", "deepseek-chat"),
    (
        "nvidia",
        "NVIDIA",
        "openai_compatible",
        "https://integrate.api.nvidia.com/v1",
        "meta/llama-3.3-70b-instruct",
    ),
    (
        "groq",
        "Groq",
        "openai_compatible",
        "https://api.groq.com/openai/v1",
        "llama-3.3-70b-versatile",
    ),
    (
        "openrouter",
        "OpenRouter",
        "openai_compatible",
        "https://openrouter.ai/api/v1",
        "openai/gpt-4o-mini",
    ),
    ("custom", "Custom", "openai_compatible", "", "model-id"),
)


class ModelManagerScreen(ModalScreen[None]):
    """Modal workspace for universal AI provider and model management (via /providers)."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "close", "Close"),
    ]

    def __init__(self, client: Any) -> None:
        super().__init__()
        self._client = client
        self._selected_preset = "openai"
        self._selected_id: str | None = None
        self._pending_delete_id: str | None = None
        self._providers: list[dict[str, Any]] = []
        self._routing: dict[str, Any] = {}
        self._busy = False
        self._bg_task: asyncio.Task[None] | None = None

    def _is_live_http(self) -> bool:
        return isinstance(self._client, HttpKairosClient) and not isinstance(
            getattr(self._client._client, "_transport", None), httpx.MockTransport
        )

    def on_unmount(self) -> None:
        if self._bg_task is not None and not self._bg_task.done():
            self._bg_task.cancel()

    def compose(self) -> ComposeResult:
        with Vertical(id="model-manager-dialog"):
            yield Static(
                f"[bold {ACCENT_CYAN}]AI PROVIDERS & MODEL ROUTING[/]  "
                f"[{TEXT_MUTED}]·  keys encrypted via Vault[/]",
                id="mm-title",
                classes="modal-title",
            )
            yield Static("", id="mm-routing-banner", classes="banner")
            with Horizontal(id="mm-preset-bar"):
                for pid, label, _kind, _url, _placeholder in _MODEL_PRESETS:
                    cls = "mm-chip -selected" if pid == "openai" else "mm-chip"
                    yield Button(label, id=f"mm-preset-{pid}", classes=cls)
            with VerticalScroll(id="mm-scroll"):
                yield DataTable(id="mm-providers-table", cursor_type="row")
                yield Static("", id="mm-models-preview", classes="footnote")
                with Horizontal(id="mm-form-grid"):
                    with Vertical(classes="form-col"):
                        yield Label("Provider ID", classes="field-label")
                        yield Input(id="mm-id", placeholder="openai")
                        yield Label("Display Name", classes="field-label")
                        yield Input(id="mm-name", placeholder="OpenAI")
                        yield Label("Base URL (HTTPS; HTTP localhost only)", classes="field-label")
                        yield Input(id="mm-url", placeholder="https://api.openai.com/v1")
                    with Vertical(classes="form-col"):
                        yield Label("Default / Manual Model ID", classes="field-label")
                        yield Input(id="mm-model", placeholder="gpt-4o-mini")
                        yield Label("API Key (masked; stored in Vault)", classes="field-label")
                        yield Input(
                            id="mm-key", placeholder="Leave blank to keep existing", password=True
                        )
                        yield Checkbox("Enabled", id="mm-enabled", value=True)
                with Horizontal(id="mm-task-row"):
                    yield Input(id="mm-task-kind", placeholder="Task override kind (e.g. triage)")
                    yield Button("Set Task Model", id="mm-set-task", classes="mm-btn")
            yield Static("", id="mm-status", classes="footnote")
            with Horizontal(id="mm-actions"):
                yield Button("Save", id="mm-save", variant="primary", classes="mm-btn")
                yield Button("Test", id="mm-test", classes="mm-btn")
                yield Button("Discover", id="mm-discover", classes="mm-btn")
                yield Button("Default", id="mm-set-default", classes="mm-btn")
                yield Button("Refresh", id="mm-refresh", classes="mm-btn")
                yield Button("Delete", id="mm-delete", classes="mm-btn")
                yield Button("Clear", id="mm-clear", classes="mm-btn")
                yield Button("Close", id="mm-close", classes="mm-btn")

    def on_mount(self) -> None:
        sync_screen_classes(self, self.app.size.width, self.app.size.height)
        table = self.query_one("#mm-providers-table", DataTable)
        table.add_columns("ID", "Name", "Adapter", "Status", "Key", "Default Model", "Health")
        self._apply_preset("openai")
        self._reload()

    def on_resize(self, event: Resize) -> None:
        sync_screen_classes(self, event.size.width, event.size.height)

    def action_close(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#mm-close")
    def _on_close(self) -> None:
        self.dismiss(None)

    def _set_status(self, text: str, *, color: str = TEXT_SECONDARY) -> None:
        self.query_one("#mm-status", Static).update(f"[{color}]{markup(text)}[/]")

    def _disarm_delete(self) -> None:
        self._pending_delete_id = None
        if self.is_mounted:
            self.query_one("#mm-delete", Button).label = "Delete"

    def _apply_preset(self, preset_id: str) -> None:
        self._disarm_delete()
        self._selected_preset = preset_id
        for pid, label, _kind, url, model_placeholder in _MODEL_PRESETS:
            self.query_one(f"#mm-preset-{pid}", Button).set_class(pid == preset_id, "-selected")
            if pid == preset_id:
                existing = next((p for p in self._providers if p.get("provider_id") == pid), None)
                self.query_one("#mm-id", Input).value = "" if pid == "custom" else pid
                self.query_one("#mm-name", Input).value = (
                    str(existing.get("display_name") or label)
                    if existing
                    else ("" if pid == "custom" else label)
                )
                self.query_one("#mm-url", Input).value = (
                    str(existing.get("base_url") or url) if existing else url
                )
                model_input = self.query_one("#mm-model", Input)
                model_input.placeholder = model_placeholder
                model_input.value = str(existing.get("default_model") or "") if existing else ""
                self.query_one("#mm-key", Input).value = ""
                self.query_one("#mm-enabled", Checkbox).value = (
                    bool(existing.get("enabled", True)) if existing else True
                )
                self._selected_id = pid if existing else None
                self._render_models_preview(existing)

    def _render_models_preview(self, entry: dict[str, Any] | None) -> None:
        preview = self.query_one("#mm-models-preview", Static)
        if not entry:
            preview.update("")
            return
        parts: list[str] = []
        full_model = str(entry.get("default_model") or "").strip()
        if full_model:
            parts.append(
                f"[{TEXT_MUTED}]Selected:[/] [{ACCENT_TEAL}]"
                f"{markup(entry.get('provider_id', ''))} / {markup(full_model)}[/]"
            )
        models = entry.get("available_models") or []
        if models:
            shown = ", ".join(models[:12])
            extra = f" (+{len(models) - 12} more)" if len(models) > 12 else ""
            parts.append(f"[{TEXT_MUTED}]Discovered:[/] {markup(shown)}{extra}")
        preview.update("   ".join(parts))

    @on(Button.Pressed)
    def _on_preset_or_action(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("mm-preset-"):
            self._apply_preset(bid.removeprefix("mm-preset-"))

    @on(Button.Pressed, "#mm-refresh")
    def _on_refresh(self) -> None:
        self._disarm_delete()
        self._set_status("Refreshing providers…")
        if self._reload():
            self._set_status(f"Loaded {len(self._providers)} provider(s).", color=COLOR_SUCCESS)

    def _reload(self) -> bool:
        try:
            data = self._client.list_providers()
        except Exception as exc:
            self._set_status(f"Failed to load providers: {exc}", color=COLOR_DANGER)
            return False
        self._providers = list(data.get("providers") or [])
        self._routing = dict(data.get("routing") or {})
        def_pid = self._routing.get("default_provider_id") or "—"
        def_mid = self._routing.get("default_model_id") or "—"
        fallbacks = self._routing.get("explicit_fallbacks") or []
        fb_text = (
            ", ".join(f"{f.get('provider_id')}:{f.get('model_id')}" for f in fallbacks)
            if fallbacks
            else "none (explicit-only; no silent fallback)"
        )
        self.query_one("#mm-routing-banner", Static).update(
            f"[bold {TEXT_PRIMARY}]DEFAULT:[/] [{ACCENT_TEAL}]{markup(def_pid)} / {markup(def_mid)}[/]   "
            f"[{TEXT_MUTED}]Fallback:[/] {markup(fb_text)}"
        )
        table = self.query_one("#mm-providers-table", DataTable)
        table.clear()
        for p in self._providers:
            status = "ENABLED" if p.get("enabled", True) else "DISABLED"
            key_display = p.get("api_key_masked") or (
                "unset" if not p.get("api_key_configured") else "••••"
            )
            health = "—"
            if p.get("last_check_ok") is True:
                health = "OK"
            elif p.get("last_check_ok") is False:
                health = "FAIL"
            table.add_row(
                markup(p.get("provider_id", "")),
                markup(p.get("display_name", "")),
                markup(p.get("kind", "")),
                status,
                markup(key_display),
                markup(p.get("default_model") or "—"),
                health,
                key=str(p.get("provider_id", "")),
            )
        if not self._providers:
            self.query_one("#mm-models-preview", Static).update("")
            self._set_status(
                "No providers configured yet. Select a preset and click Save Provider."
            )
        return True

    @on(DataTable.RowHighlighted, "#mm-providers-table")
    def _on_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if not self.is_running or event.row_key is None:
            return
        pid = str(event.row_key.value)
        entry = next((p for p in self._providers if p.get("provider_id") == pid), None)
        if entry is None:
            return
        self._disarm_delete()
        self._selected_id = pid
        self.query_one("#mm-id", Input).value = str(entry.get("provider_id") or "")
        self.query_one("#mm-name", Input).value = str(entry.get("display_name") or "")
        self.query_one("#mm-url", Input).value = str(entry.get("base_url") or "")
        self.query_one("#mm-model", Input).value = str(entry.get("default_model") or "")
        self.query_one("#mm-key", Input).value = ""
        self.query_one("#mm-enabled", Checkbox).value = bool(entry.get("enabled", True))
        self._render_models_preview(entry)

    @on(Button.Pressed, "#mm-save")
    def _on_save(self) -> None:
        pid = self.query_one("#mm-id", Input).value.strip().lower()
        name = self.query_one("#mm-name", Input).value.strip()
        url = self.query_one("#mm-url", Input).value.strip()
        model = self.query_one("#mm-model", Input).value.strip()
        key = self.query_one("#mm-key", Input).value.strip() or None
        enabled = self.query_one("#mm-enabled", Checkbox).value
        if not pid:
            self._set_status("Provider ID is required.", color=COLOR_DANGER)
            return
        try:
            exists = any(p.get("provider_id") == pid for p in self._providers)
            if exists:
                self._client.update_provider(
                    pid,
                    {
                        "display_name": name or pid,
                        "base_url": url,
                        "default_model": model,
                        "api_key": key,
                        "enabled": enabled,
                    },
                )
                self._set_status(f"Updated provider '{pid}'.", color=COLOR_SUCCESS)
            else:
                self._client.create_provider(
                    {
                        "provider_id": pid,
                        "preset": self._selected_preset,
                        "display_name": name or pid,
                        "base_url": url,
                        "default_model": model,
                        "api_key": key,
                        "enabled": enabled,
                    }
                )
                self._set_status(f"Added provider '{pid}'.", color=COLOR_SUCCESS)
            self.query_one("#mm-key", Input).value = ""
            self._selected_id = pid
            self._reload()
        except Exception as exc:
            self._set_status(str(exc), color=COLOR_DANGER)

    @on(Button.Pressed, "#mm-test")
    def _on_test(self) -> None:
        if self._busy:
            return
        pid = self.query_one("#mm-id", Input).value.strip().lower() or self._selected_id
        if not pid:
            self._set_status("Select or enter a provider ID first.", color=COLOR_DANGER)
            return
        if self.query_one("#mm-key", Input).value.strip():
            self._set_status(
                "Click Save first to encrypt the new API key in Vault, then click Test.",
                color=COLOR_WARNING,
            )
            return
        self._disarm_delete()
        self._set_status(f"Testing connection to '{pid}'…", color=ACCENT_CYAN)
        if self._is_live_http():
            self._busy = True
            self._bg_task = asyncio.create_task(self._run_test_async(pid))
            return
        try:
            res = self._client.test_provider(pid)
            self._apply_test_result(pid, res)
        except Exception as exc:
            self._set_status(str(exc), color=COLOR_DANGER)

    def _apply_test_result(self, pid: str, res: dict[str, Any]) -> None:
        color = COLOR_SUCCESS if res.get("ok") else COLOR_DANGER
        tested_model = res.get("model_id") or self.query_one("#mm-model", Input).value.strip()
        target = f"{pid} / {tested_model}" if tested_model else pid
        self._set_status(
            f"[{res.get('category', 'result')}] {target} — {res.get('message', '')} "
            f"({res.get('latency_ms', 0)} ms)",
            color=color,
        )
        self._reload()

    async def _run_test_async(self, pid: str) -> None:
        try:
            res = await asyncio.to_thread(self._client.test_provider, pid)
            if self.is_mounted:
                self._apply_test_result(pid, res)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if self.is_mounted:
                self._set_status(str(exc), color=COLOR_DANGER)
        finally:
            self._busy = False

    @on(Button.Pressed, "#mm-discover")
    def _on_discover(self) -> None:
        if self._busy:
            return
        pid = self.query_one("#mm-id", Input).value.strip().lower() or self._selected_id
        if not pid:
            self._set_status("Select or enter a provider ID first.", color=COLOR_DANGER)
            return
        self._disarm_delete()
        self._set_status(f"Discovering models from '{pid}'…", color=ACCENT_CYAN)
        if self._is_live_http():
            self._busy = True
            self._bg_task = asyncio.create_task(self._run_discover_async(pid))
            return
        try:
            res = self._client.discover_provider_models(pid)
            self._apply_discover_result(pid, res)
        except Exception as exc:
            self._set_status(str(exc), color=COLOR_DANGER)

    def _apply_discover_result(self, pid: str, res: dict[str, Any]) -> None:
        models = res.get("models") or []
        self._set_status(f"Discovered {len(models)} model(s) from '{pid}'.", color=COLOR_SUCCESS)
        self._reload()

    async def _run_discover_async(self, pid: str) -> None:
        try:
            res = await asyncio.to_thread(self._client.discover_provider_models, pid)
            if self.is_mounted:
                self._apply_discover_result(pid, res)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if self.is_mounted:
                self._set_status(str(exc), color=COLOR_DANGER)
        finally:
            self._busy = False

    @on(Button.Pressed, "#mm-set-default")
    def _on_set_default(self) -> None:
        pid = self.query_one("#mm-id", Input).value.strip().lower() or self._selected_id
        model = self.query_one("#mm-model", Input).value.strip()
        if not pid or not model:
            self._set_status("Provider ID and Model ID are required.", color=COLOR_DANGER)
            return
        if not any(p.get("provider_id") == pid for p in self._providers):
            self._set_status(
                f"Provider '{pid}' isn't saved yet. Save it first, then set it as default.",
                color=COLOR_DANGER,
            )
            return
        try:
            self._client.update_provider_routing(
                {
                    "default_provider_id": pid,
                    "default_model_id": model,
                    "task_models": dict(self._routing.get("task_models") or {}),
                    "explicit_fallbacks": list(self._routing.get("explicit_fallbacks") or []),
                }
            )
            self._set_status(f"Default model set to {pid} / {model}.", color=COLOR_SUCCESS)
            self._reload()
        except Exception as exc:
            self._set_status(str(exc), color=COLOR_DANGER)

    @on(Button.Pressed, "#mm-set-task")
    def _on_set_task(self) -> None:
        task_kind = self.query_one("#mm-task-kind", Input).value.strip().lower()
        pid = self.query_one("#mm-id", Input).value.strip().lower() or self._selected_id
        model = self.query_one("#mm-model", Input).value.strip()
        if not task_kind or not pid or not model:
            self._set_status(
                "Task kind, provider ID, and model ID are required.", color=COLOR_DANGER
            )
            return
        if not any(p.get("provider_id") == pid for p in self._providers):
            self._set_status(
                f"Provider '{pid}' isn't saved yet. Save it first, then route task '{task_kind}'.",
                color=COLOR_DANGER,
            )
            return
        try:
            tasks = dict(self._routing.get("task_models") or {})
            tasks[task_kind] = {"provider_id": pid, "model_id": model}
            self._client.update_provider_routing(
                {
                    "default_provider_id": self._routing.get("default_provider_id"),
                    "default_model_id": self._routing.get("default_model_id"),
                    "task_models": tasks,
                    "explicit_fallbacks": list(self._routing.get("explicit_fallbacks") or []),
                }
            )
            self._set_status(f"Task '{task_kind}' routed to {pid} / {model}.", color=COLOR_SUCCESS)
            self._reload()
        except Exception as exc:
            self._set_status(str(exc), color=COLOR_DANGER)

    @on(Button.Pressed, "#mm-delete")
    def _on_delete(self) -> None:
        pid = self.query_one("#mm-id", Input).value.strip().lower() or self._selected_id
        if not pid:
            self._set_status("Select a provider to delete.", color=COLOR_DANGER)
            return
        if self._pending_delete_id != pid:
            self._pending_delete_id = pid
            self.query_one("#mm-delete", Button).label = "Confirm Delete"
            self._set_status(
                f"Click 'Confirm Delete' again to remove provider '{pid}'.",
                color=COLOR_WARNING,
            )
            return
        try:
            self._client.delete_provider(pid)
            self._selected_id = None
            self._disarm_delete()
            self._set_status(f"Deleted provider '{pid}'.", color=COLOR_SUCCESS)
            self._reload()
        except Exception as exc:
            self._disarm_delete()
            self._set_status(str(exc), color=COLOR_DANGER)

    @on(Button.Pressed, "#mm-clear")
    def _on_clear(self) -> None:
        self._disarm_delete()
        self._selected_id = None
        self.query_one("#mm-id", Input).value = ""
        self.query_one("#mm-name", Input).value = ""
        self.query_one("#mm-url", Input).value = ""
        self.query_one("#mm-model", Input).value = ""
        self.query_one("#mm-key", Input).value = ""
        self.query_one("#mm-task-kind", Input).value = ""
        self.query_one("#mm-enabled", Checkbox).value = True
        self._set_status("Form cleared.")
