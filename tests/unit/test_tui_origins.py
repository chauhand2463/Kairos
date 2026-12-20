"""Origin normalization keeps the explicit scheme://host:port contract."""

from __future__ import annotations

import pytest
from tui.screens import normalize_origin


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("flipkart.com", "https://flipkart.com:443"),
        ("https://flipkart.com", "https://flipkart.com:443"),
        ("http://flipkart.com", "http://flipkart.com:80"),
        ("https://flipkart.com:8443", "https://flipkart.com:8443"),
        ("  flipkart.com  ", "https://flipkart.com:443"),
        ("https://[::1]", "https://[::1]:443"),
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
    ],
)
def test_invalid_or_ambiguous_inputs_are_left_for_the_contract(invalid: str) -> None:
    assert normalize_origin(invalid) == invalid.strip()
