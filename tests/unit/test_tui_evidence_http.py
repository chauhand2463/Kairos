"""Tests for the Burp Suite-style HTTP Evidence Inspector (Pretty / Raw / Hex)."""

from __future__ import annotations

import base64
import json

import pytest
from textual.widgets import Button, Static
from tui.app import KairosApp
from tui.client import FakeKairosClient
from tui.theme import (
    format_hex_dump,
    parse_evidence_http_message,
    render_evidence_http,
)


def _double_encode(payload: dict[str, object]) -> str:
    return json.dumps({"bytes": json.dumps(payload)})


def test_pretty_raw_hex_http_response_html() -> None:
    html = "<!doctype html><html><body><h1>Hello</h1></body></html>"
    b64 = base64.b64encode(html.encode("utf-8")).decode("ascii")
    raw = _double_encode(
        {
            "status": 200,
            "headers": {"content-type": "text/html; charset=utf-8", "server": "openresty"},
            "body_b64": b64,
        }
    )

    pretty = render_evidence_http(raw, mode="pretty", is_response=True)
    assert "HTTP/1.1 200 OK" in pretty
    assert "content-type" in pretty
    assert "openresty" in pretty
    assert "Hello" in pretty
    assert b64 not in pretty
    assert "Body:" in pretty

    plain = render_evidence_http(raw, mode="raw", is_response=True)
    assert "HTTP/1.1 200 OK" in plain
    assert "content-type: text/html; charset=utf-8" in plain
    assert "<h1>Hello</h1>" in plain

    hexdump = render_evidence_http(raw, mode="hex", is_response=True)
    assert "00000000" in hexdump
    assert "HTTP/1.1" in hexdump
    assert "48 54 54 50" in hexdump


def test_request_rendering_all_three_modes() -> None:
    body = json.dumps({"user": "alice", "password": "super-secret-value"})
    b64 = base64.b64encode(body.encode("utf-8")).decode("ascii")
    raw = _double_encode(
        {
            "method": "POST",
            "url": "http://crapi-web:80/api/login",
            "headers": {
                "host": "crapi-web",
                "authorization": "Bearer eyJSECRET",
                "cookie": "session=abc123",
                "content-type": "application/json",
            },
            "body_b64": b64,
        }
    )

    for mode in ("pretty", "raw", "hex"):
        rendered = render_evidence_http(raw, mode=mode, is_response=False)
        # Never leak secrets in any mode
        assert "eyJSECRET" not in rendered
        assert "abc123" not in rendered
        assert "super-secret-value" not in rendered
        if mode != "hex":
            assert "REDACTED" in rendered
            assert "POST" in rendered
            assert "http://crapi-web:80/api/login" in rendered
        else:
            assert "50 4f 53 54" in rendered  # "POST"


def test_binary_response_does_not_dump_base64() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01"
    b64 = base64.b64encode(png_bytes).decode("ascii")
    raw = _double_encode(
        {
            "status": 200,
            "headers": {"content-type": "image/png"},
            "body_b64": b64,
        }
    )

    pretty = render_evidence_http(raw, mode="pretty", is_response=True)
    assert "BINARY CONTENT" in pretty
    assert "image/png" in pretty
    assert f"{len(png_bytes)} bytes" in pretty
    assert b64 not in pretty

    hexdump = render_evidence_http(raw, mode="hex", is_response=True)
    assert "89 50 4e 47" in hexdump


def test_empty_and_invalid_base64_and_missing_metadata() -> None:
    assert "empty" in render_evidence_http("", mode="pretty", is_response=True)

    invalid_b64 = _double_encode({"body_b64": "!!!not-valid-base64!!!"})
    parsed = parse_evidence_http_message(invalid_b64, is_response=True)
    assert parsed.status_code is None
    assert parsed.headers == {}
    assert parsed.body_error == "invalid base64 body"
    pretty = render_evidence_http(invalid_b64, mode="pretty", is_response=True)
    assert "HTTP/1.1" not in pretty
    assert "invalid base64 body" in pretty


def test_truncated_double_encoded_preview_recovers_decoded_body() -> None:
    html = "<!doctype html><html><body>" + ("<p>line</p>" * 400) + "</body></html>"
    b64 = base64.b64encode(html.encode("utf-8")).decode("ascii")
    full = _double_encode({"status": 200, "headers": {"server": "nginx"}, "body_b64": b64})
    truncated = full[:4000]

    pretty = render_evidence_http(truncated, mode="pretty", is_response=True)
    assert "<!doctype html>" in pretty
    assert "truncated" in pretty.lower()


def test_large_response_and_hex_truncation() -> None:
    large = "A" * 5000
    raw = _double_encode(
        {
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "body_b64": base64.b64encode(large.encode("utf-8")).decode("ascii"),
        }
    )
    pretty = render_evidence_http(raw, mode="pretty", is_response=True, max_chars=200)
    assert "truncated" in pretty.lower()
    raw_out = render_evidence_http(raw, mode="raw", is_response=True, max_chars=200)
    assert "truncated" in raw_out.lower()
    hex_out = format_hex_dump(large.encode("utf-8"), max_bytes=64)
    assert "truncated at 64 of 5000 bytes" in hex_out


def test_plain_text_http_fallback_redacts_secrets() -> None:
    plain = (
        "GET /profile HTTP/1.1\n"
        "Host: example.test\n"
        "Authorization: Bearer topsecret\n\n"
        '{"token": "tok_secret"}'
    )
    pretty = render_evidence_http(plain, mode="pretty", is_response=False)
    assert "topsecret" not in pretty
    assert "tok_secret" not in pretty
    assert "REDACTED" in pretty


@pytest.mark.asyncio
async def test_evidence_screen_switches_pretty_raw_hex_without_mutating_view() -> None:
    client = FakeKairosClient.demo()
    app = KairosApp(client=client, skip_splash=True)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.press("4")
        await pilot.pause(0.2)

        # Inject a sample double-encoded HTML view directly for UI mode switching check
        html = "<html><body>Demo</body></html>"
        b64 = base64.b64encode(html.encode("utf-8")).decode("ascii")
        req_json = _double_encode(
            {"method": "GET", "url": "http://crapi-web:80/", "headers": {"host": "crapi-web"}}
        )
        res_json = _double_encode(
            {"status": 200, "headers": {"content-type": "text/html"}, "body_b64": b64}
        )

        class _View:
            redacted_request_preview = req_json
            redacted_response_preview = res_json

        view = _View()
        app._current_evidence_view = view
        app._render_evidence_http_panes(view)
        await pilot.pause(0.05)

        assert "HTTP/1.1 200 OK" in str(app.query_one("#evidence-res-pane", Static).content)
        assert app.query_one("#ev-mode-pretty", Button).has_class("-selected")

        await pilot.click("#ev-mode-raw")
        await pilot.pause(0.05)
        assert "SANITIZED RESPONSE (RAW)" in str(
            app.query_one("#evidence-res-pane", Static).content
        )
        assert app.query_one("#ev-mode-raw", Button).has_class("-selected")

        await pilot.click("#ev-mode-hex")
        await pilot.pause(0.05)
        res_hex = str(app.query_one("#evidence-res-pane", Static).content)
        assert "SANITIZED RESPONSE (HEX)" in res_hex
        assert "00000000" in res_hex
        assert app.query_one("#ev-mode-hex", Button).has_class("-selected")

        # Original view strings remain untouched
        assert view.redacted_request_preview == req_json
        assert view.redacted_response_preview == res_json
