"""Open one page in a real browser and record the requests its scripts make (ADR 024).

The browser never talks to a target. Every request it makes stops in ``Visit.handle``,
and only ``fetch``, which asks the egress proxy, can answer it. Requests that could
change something, or that go to another site, are written down but never sent.
"""

from __future__ import annotations

import html
import json
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from playwright.sync_api import Error as BrowserError
from playwright.sync_api import Page, Request, Route, sync_playwright
from policy_engine.validators import ends_session

VISIT_SECONDS = 45.0
MAX_REQUESTS = 40
MAX_CLICKS = 15
MAX_RECORDED = 200
MAX_REDIRECTS = 5
MAX_PAGE_CHARACTERS = 2_000_000
CONNECT_TIMEOUT_MS = 10_000
PAGE_TIMEOUT_MS = 10_000
SCRIPT_TIMEOUT_MS = 2_000
QUIET_MS = 300
MAX_SETTLE_SECONDS = 5.0

# A second wall behind Visit.handle: what a page sends around it, such as a WebSocket,
# goes to a proxy that does not exist. The browser server ignores command line switches,
# so the two functions that send UDP, and so use no proxy, are removed in every page.
LAUNCH_OPTIONS: dict[str, Any] = {"headless": True, "proxy": {"server": "http://127.0.0.1:9"}}
NO_UDP_SCRIPT = (
    "for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'WebTransport'])"
    " delete window[name]"
)

_CLICKABLE = (
    "button, input[type=submit], [role=button], [role=tab], [role=link], "
    "a:not([href]), a[href^='#']"
)
_NOT_NEEDED = frozenset({"image", "media", "font", "stylesheet"})
# The body arrives decoded, and the browser must not keep a session or a security setting.
_DROPPED_HEADERS = frozenset(
    {
        "content-encoding",
        "content-length",
        "transfer-encoding",
        "set-cookie",
        "strict-transport-security",
    }
)


@dataclass(frozen=True, slots=True)
class Answer:
    status: int
    headers: dict[str, str]
    body: bytes


def _site(url: str) -> tuple[str, str | None, int | None]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname, parts.port or {"http": 80, "https": 443}.get(parts.scheme)


def _field_names(request: Request) -> list[str]:
    """Names only: a value may be personal data that somebody typed."""

    body = request.post_data_buffer or b""
    if "x-www-form-urlencoded" in request.headers.get("content-type", ""):
        return sorted({name for name, _ in parse_qsl(body.decode("utf-8", "replace"))})
    with suppress(ValueError):
        parsed = json.loads(body)
        return sorted(parsed) if isinstance(parsed, dict) else []
    return []


@dataclass(slots=True)
class Visit:
    page_url: str
    fetch: Callable[[str], Answer | None]
    deadline: float
    answers: dict[str, Answer | None]
    page_html: str = ""
    stopped_early: bool = False
    _handled: int = 0
    _requests: dict[tuple[str, str], list[str]] = field(default_factory=dict)

    @property
    def requests(self) -> list[dict[str, Any]]:
        return [
            {"method": method, "url": url, "fields": fields}
            for (method, url), fields in self._requests.items()
        ]

    def note(self, method: str, url: str, fields: list[str]) -> None:
        if len(self._requests) < MAX_RECORDED:
            self._requests.setdefault((method, url.split("#", 1)[0]), fields)

    def _answer(self, method: str, url: str, fields: list[str]) -> Answer | None:
        self.note(method, url, fields)
        parts = urlsplit(url)
        if method != "GET" or _site(url) != _site(self.page_url) or ends_session(parts.path):
            return None
        path = parts.path or "/"
        if parts.query:
            path = f"{path}?{parts.query}"
        if path not in self.answers:
            if len(self.answers) >= MAX_REQUESTS or time.monotonic() > self.deadline:
                self.stopped_early = True
                return None
            self.answers[path] = self.fetch(path)
        return self.answers[path]

    def handle(self, route: Route) -> None:
        # The page may be gone by the time its request is answered.
        with suppress(BrowserError):
            self._handle(route)

    def _handle(self, route: Route) -> None:
        self._handled += 1
        request = route.request
        if request.resource_type in _NOT_NEEDED:
            route.abort()
            return
        url, fields = request.url, _field_names(request)
        for _ in range(MAX_REDIRECTS):
            answer = self._answer(request.method, url, fields)
            if answer is None:
                break
            location = answer.headers.get("location") if 300 <= answer.status < 400 else None
            if location is None:
                headers = {k: v for k, v in answer.headers.items() if k not in _DROPPED_HEADERS}
                route.fulfill(status=answer.status, headers=headers, body=answer.body)
                return
            url = urljoin(url, location)
            if request.is_navigation_request():
                # The browser follows a real redirect without asking handle() again.
                refresh = f'<meta http-equiv="refresh" content="0;url={html.escape(url)}">'
                route.fulfill(status=200, content_type="text/html", body=refresh)
                return
        route.abort()

    def load(self, page: Page) -> None:
        page.goto(self.page_url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT_MS)
        self.settle(page)

    def settle(self, page: Page) -> None:
        """Wait until the page has stopped asking for things."""

        end = min(self.deadline, time.monotonic() + MAX_SETTLE_SECONDS)
        before = -1
        while before != self._handled and time.monotonic() < end:
            before = self._handled
            page.wait_for_timeout(QUIET_MS)

    def explore(self, page: Page) -> None:
        self.load(page)
        self.page_html = str(_in_page(page, "e => e.outerHTML"))[:MAX_PAGE_CHARACTERS]
        count = int(_in_page(page, "(e, css) => e.querySelectorAll(css).length", _CLICKABLE))
        for index in range(min(count, MAX_CLICKS)):
            if time.monotonic() > self.deadline:
                self.stopped_early = True
                return
            # Reloading is free, because every answer is kept for this visit.
            with suppress(BrowserError):
                self.load(page)
                button = page.locator(_CLICKABLE).nth(index)
                button.evaluate("e => e.click()", timeout=SCRIPT_TIMEOUT_MS)
                self.settle(page)
                links = "e => [...e.querySelectorAll('a[href]')].map(a => a.href)"
                for link in _in_page(page, links):
                    self.note("GET", str(link), [])

    def _crashed(self, _page: Page) -> None:
        self.stopped_early = True


def _in_page(page: Page, script: str, argument: Any = None) -> Any:
    # Only a locator has a time limit here; a page may loop forever.
    return page.locator("html").evaluate(script, argument, timeout=SCRIPT_TIMEOUT_MS)


def browse(
    browser_url: str,
    page_url: str,
    first: Answer,
    fetch: Callable[[str], Answer | None],
    *,
    deadline: float,
) -> Visit:
    """Visit ``page_url``, whose answer is ``first``. Raises BrowserError if that fails."""

    parts = urlsplit(page_url)
    path = f"{parts.path or '/'}?{parts.query}" if parts.query else parts.path or "/"
    visit = Visit(page_url, fetch, deadline, {path: first})
    with sync_playwright() as playwright:
        # The browser server starts a new browser for every connection.
        browser = playwright.chromium.connect(
            browser_url,
            timeout=CONNECT_TIMEOUT_MS,
            headers={"x-playwright-launch-options": json.dumps(LAUNCH_OPTIONS)},
        )
        try:
            context = browser.new_context(service_workers="block", accept_downloads=False)
            context.add_init_script(NO_UDP_SCRIPT)
            context.route("**/*", visit.handle)
            page = context.new_page()
            page.on("crash", visit._crashed)
            visit.explore(page)
            if not browser.is_connected():
                raise BrowserError("the browser stopped during the visit")
        finally:
            browser.close()
    return visit
