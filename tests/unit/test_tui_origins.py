"""Origin normalization keeps the explicit scheme://host:port contract."""

from __future__ import annotations

import pytest
from tui.screens import classify_target_origin, normalize_origin


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("flipkart.com", "https://flipkart.com:443"),
        ("https://flipkart.com", "https://flipkart.com:443"),
        ("http://flipkart.com", "http://flipkart.com:80"),
        ("https://flipkart.com:8443", "https://flipkart.com:8443"),
        ("  flipkart.com  ", "https://flipkart.com:443"),
        ("https://[::1]", "https://[::1]:443"),
        ("http://crapi-web", "http://crapi-web:80"),
        ("http://juice-shop:3000", "http://juice-shop:3000"),
        ("http://aegis-shop:8000", "http://aegis-shop:8000"),
        ("http://172.18.0.6:8000", "http://172.18.0.6:8000"),
        ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
    ],
)
def test_bare_hosts_get_explicit_defaults(typed: str, expected: str) -> None:
    assert normalize_origin(typed) == expected


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "https://flipkart.com/search?q=x",
        "https://user:pass@flipkart.com:443",
        "ftp://flipkart.com:21",
        "https://[::1",
        "http://example.com:99999",
    ],
)
def test_invalid_or_ambiguous_inputs_are_left_for_the_contract(invalid: str) -> None:
    assert normalize_origin(invalid) == invalid.strip()


@pytest.mark.parametrize(
    ("origin", "allow_private", "cidrs", "expected_kind"),
    [
        ("", False, (), "EMPTY"),
        ("https://user:pass@example.com:443", False, (), "INVALID"),
        ("https://example.com:443/path", False, (), "INVALID"),
        ("http://example.com:0", False, (), "INVALID"),
        ("http://127.0.0.1:8080", True, ("172.16.0.0/12",), "BLOCKED"),
        ("http://localhost:3000", True, ("172.16.0.0/12",), "BLOCKED"),
        ("http://[::1]:8080", True, ("172.16.0.0/12",), "BLOCKED"),
        ("http://[::ffff:127.0.0.1]:8080", True, ("172.16.0.0/12",), "BLOCKED"),
        ("http://169.254.169.254:80", True, ("169.254.0.0/16",), "BLOCKED"),
        ("http://172.18.0.6:8000", False, (), "PRIVATE_NEEDS_OPT_IN"),
        ("http://172.18.0.6:8000", True, ("172.16.0.0/12",), "PRIVATE_ALLOWED"),
        ("http://crapi-web:80", False, (), "PRIVATE_NEEDS_OPT_IN"),
        ("http://crapi-web:80", True, ("172.16.0.0/12",), "DOCKER_SERVICE"),
        ("https://authorized-example.com:443", False, (), "PUBLIC"),
        ("https://93.184.216.34:443", False, (), "PUBLIC"),
    ],
)
def test_classify_target_origin(
    origin: str, allow_private: bool, cidrs: tuple[str, ...], expected_kind: str
) -> None:
    kind, message = classify_target_origin(
        origin, allow_private_ranges=allow_private, allowed_private_cidrs=cidrs
    )
    assert kind == expected_kind
    assert message
