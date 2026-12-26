"""A real browser on a page made of scripts. Only the network is replaced (ADR 024)."""

from __future__ import annotations

import json
import socket
import time

import pytest
from tests.fixtures.browser import browser_server  # noqa: F401

from workers.browser import Answer, BrowserError, Visit, browse

ORIGIN = "http://shop.example.test:8000"
PAGE = """<html><body><div id="app"></div><img src="/logo.png"><script>
fetch("/api/orders?page=1").then(r => r.json()).then(orders => {
  document.cookie; document.querySelector("#app").innerHTML =
    orders.map(o => `<button onclick="fetch('/api/orders/${o}')">${o}</button>`).join("") +
    `<button onclick="fetch('/logout')">bye</button>` +
    `<button onclick="document.body.innerHTML = '<a href=/invoices/7>7</a>'">more</button>`;
});
fetch("/old");
fetch("/api/orders", {method: "POST", body: JSON.stringify({sku: "typed-by-somebody"})});
fetch("http://127.0.0.1:PORT/direct");
new WebSocket("ws://127.0.0.1:PORT/socket");
const frame = document.body.appendChild(document.createElement("iframe"));
for (const w of [window, frame.contentWindow]) if (w.RTCPeerConnection) {
const call = new w.RTCPeerConnection({iceServers: [{urls: "stun:127.0.0.1:PORT"}]});
call.createDataChannel("x");
call.createOffer().then(offer => call.setLocalDescription(offer));
}
</script></body></html>"""


def _visit(
    server: str, page: str, answers: dict[str, Answer], path: str = "/"
) -> tuple[Visit, list[str]]:
    asked: list[str] = []

    def fetch(wanted: str) -> Answer | None:
        asked.append(wanted)
        return answers.get(wanted)

    first = Answer(200, {"content-type": "text/html", "set-cookie": "sid=1"}, page.encode())
    return browse(server, ORIGIN + path, first, fetch, deadline=time.monotonic() + 30), asked


def _json(value: object) -> Answer:
    return Answer(200, {"content-type": "application/json"}, json.dumps(value).encode())


def test_a_page_of_scripts_is_explored_only_through_fetch(browser_server: str) -> None:  # noqa: F811
    with (
        socket.create_server(("127.0.0.1", 0)) as direct,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams,
    ):
        direct.settimeout(0.2)
        datagrams.settimeout(0.2)
        datagrams.bind(direct.getsockname())
        port = str(direct.getsockname()[1])
        visit, asked = _visit(
            browser_server,
            PAGE.replace("PORT", port),
            {
                "/api/orders?page=1": _json([1001, 2001]),
                "/api/orders/1001": _json({}),
                "/api/orders/2001": _json({}),
                "/old": Answer(307, {"location": "/new"}, b""),
                "/new": _json({}),
            },
        )
        with pytest.raises(TimeoutError):
            direct.accept()
        with pytest.raises(TimeoutError):
            datagrams.recv(100)

    # Each address once, although the page was reloaded for every button.
    assert sorted(asked) == [
        "/api/orders/1001",
        "/api/orders/2001",
        "/api/orders?page=1",
        "/new",
        "/old",
    ]
    seen = {(item["method"], item["url"]): item["fields"] for item in visit.requests}
    assert seen[("POST", f"{ORIGIN}/api/orders")] == ["sku"]
    assert ("GET", f"{ORIGIN}/logout") in seen
    assert ("GET", f"{ORIGIN}/invoices/7") in seen
    assert ("GET", f"http://127.0.0.1:{port}/direct") in seen
    assert "typed-by-somebody" not in str(visit.requests)
    assert ">2001</button>" in visit.page_html
    assert not visit.stopped_early


def test_a_redirected_page_stays_inside_the_visit(browser_server: str) -> None:  # noqa: F811
    page = "<script>if (location.pathname == '/') location = '/go'</script>"
    visit, asked = _visit(
        browser_server,
        page,
        {
            "/go": Answer(302, {"location": "http://other.example.test/in"}, b""),
        },
    )
    assert asked == ["/go"]
    assert "http://other.example.test/in" in [item["url"] for item in visit.requests]


def test_a_page_that_never_stops_is_a_failed_visit(browser_server: str) -> None:  # noqa: F811
    started = time.monotonic()
    with pytest.raises(BrowserError):
        _visit(browser_server, "<script>setTimeout(() => {while (true) {}}, 50)</script>", {})
    assert time.monotonic() - started < 20


def test_no_browser_is_a_failed_visit() -> None:
    with pytest.raises(BrowserError):
        _visit("ws://127.0.0.1:9/", "<script></script>", {})
