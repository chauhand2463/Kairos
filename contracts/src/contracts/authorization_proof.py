"""Checks the written permission recorded for a REAL_WORLD engagement.

Only the form can be checked here: that a field holds a usable link or document
reference instead of a placeholder. Whether the permission is genuine is for the
person who approves the engagement, so the operator sees it again before a start.
"""

from __future__ import annotations

from typing import Final
from urllib.parse import urlsplit

from contracts.validation import host_in_domain, validate_absolute_http_url

_PLACEHOLDERS: Final[frozenset[str]] = frozenset(
    {
        "abc",
        "asdf",
        "dummy",
        "example",
        "fake",
        "foo",
        "foobar",
        "na",
        "no",
        "none",
        "null",
        "ok",
        "pending",
        "placeholder",
        "proof",
        "qwerty",
        "sample",
        "tbd",
        "test",
        "testing",
        "todo",
        "unknown",
        "yes",
    }
)
_DOCUMENT_ENDINGS: Final[tuple[str, ...]] = (
    ".doc",
    ".docx",
    ".eml",
    ".html",
    ".jpeg",
    ".jpg",
    ".md",
    ".msg",
    ".pdf",
    ".png",
    ".txt",
)
# Reserved for documentation and tests, so no real document is published there.
_RESERVED_DOMAINS: Final[tuple[str, ...]] = (
    "example",
    "example.com",
    "example.net",
    "example.org",
    "invalid",
    "test",
)


def _is_placeholder(value: str) -> bool:
    letters = "".join(character for character in value.casefold() if character.isalpha())
    return letters in _PLACEHOLDERS or len(set(letters)) < 2


def _name_problem(field: str, value: str) -> str | None:
    text = value.strip()
    if not text:
        return f"{field} is missing"
    if len(text) < 3 or _is_placeholder(text):
        return f"{field} {text!r} is not a real name"
    return None


def _reference_problem(field: str, value: str) -> str | None:
    text = value.strip()
    if not text:
        return f"{field} is missing"
    if text.lower().startswith(("http://", "https://")):
        try:
            host = (urlsplit(validate_absolute_http_url(text)).hostname or "").lower()
        except ValueError as exc:
            return f"{field} is not a valid link: {exc}"
        if "." not in host or any(host_in_domain(host, domain) for domain in _RESERVED_DOMAINS):
            return f"{field} must link to the real document, not to {host!r}"
        return None
    has_number_or_ending = any(character.isdigit() for character in text) or text.lower().endswith(
        _DOCUMENT_ENDINGS
    )
    if len(text) < 6 or _is_placeholder(text) or not has_number_or_ending:
        return (
            f"{field} must be a link (https://...) or a document reference such as "
            "'SEC-1042' or 'signed-scope.pdf'"
        )
    return None


def proof_problems(
    *,
    program_name: str,
    authorization_source: str,
    evidence_of_authorization: str | None,
    program_policy_reference: str | None,
) -> list[str]:
    """Everything that stops these fields from being usable proof of permission."""

    problems = [
        _name_problem("program_name", program_name),
        _name_problem("authorization_source", authorization_source),
        _reference_problem("evidence_of_authorization", evidence_of_authorization or ""),
    ]
    if program_policy_reference and program_policy_reference.strip():
        # Optional, but a placeholder here would look like a checked policy.
        problems.append(_reference_problem("program_policy_reference", program_policy_reference))
    return [problem for problem in problems if problem is not None]
