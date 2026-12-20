"""Animated splash and responsive modal screens for the Kairos TUI."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, ClassVar
from urllib.parse import urlsplit

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Center, Horizontal, Middle, Vertical, VerticalScroll
from textual.css.scalar import ScalarOffset
from textual.events import Click, Resize
from textual.screen import ModalScreen
from textual.timer import Timer
from textual.widgets import Button, Input, Label, Static

from contracts.api_models import ProbeActionRequest
from tui.theme import (
    ACCENT_CYAN,
    ACCENT_TEAL,
    COLOR_DANGER,
    COLOR_SUCCESS,
    LOGO_COMPACT,
    LOGO_FULL,
    SPINNER_FRAMES,
    SPLASH_STAGES,
    TEXT_MUTED,
    TEXT_SECONDARY,
    markup,
    render_gradient_logo,
    render_progress_bar,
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

    for idx, dx in enumerate((2, -2, 1, -1, 0)):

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
        self._anim_timer: Timer | None = None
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

        self.set_timer(0.08, _settle)
        self._render_frame()
        self._anim_timer = self.set_interval(self._TICK, self._tick)

    def on_unmount(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None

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

    def _begin_dismiss(self) -> None:
        if self._dismissing:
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
            on_complete=lambda: self.dismiss(None),
        )

    def on_click(self, _event: Click) -> None:
        self.action_skip()

    def action_skip(self) -> None:
        if self._anim_timer is not None:
            self._anim_timer.stop()
            self._anim_timer = None
        self._dismissing = True
        self.dismiss(None)


class ConfirmStartScreen(ModalScreen[bool]):
    """Typed hostname confirmation before an assessment is started."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "cancel", "Cancel", show=True),
    ]

    def __init__(self, assessment_name: str, origins: Sequence[str]) -> None:
        super().__init__()
        self._assessment_name = assessment_name
        self._origins = list(origins)
        self._expected = expected_hostname(self._origins)

    def compose(self) -> ComposeResult:
        origins = ", ".join(self._origins) or "(no origins)"
        with Middle(), Center(), Vertical(id="confirm-start-dialog", classes="modal-dialog"):
            yield Static(
                f"[bold {COLOR_DANGER}]▲ CONFIRM START TARGET[/]",
                classes="modal-title",
            )
            yield Static(
                "Type the exact authorized hostname before starting this assessment. "
                "The TUI never contacts a target directly.",
                classes="modal-copy",
            )
            yield Static(
                f"[{TEXT_SECONDARY}]Assessment:[/] [bold]{markup(self._assessment_name)}[/]\n"
                f"[{TEXT_SECONDARY}]Authorized origins:[/] [{ACCENT_CYAN}]{markup(origins)}[/]",
                classes="modal-meta",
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
