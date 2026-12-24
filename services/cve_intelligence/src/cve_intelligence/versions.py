"""Compare version numbers the way vendors write them. Pure code."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from math import inf

from contracts.cve import VersionRange

_VERSION = re.compile(r"v?(\d{1,18}(?:\.\d{1,18}){0,9})(.*)", re.DOTALL)
_BEFORE = re.compile(
    r"[-._~ ]?(dev|snapshot|canary|alpha|a|beta|b|milestone|m|preview|pre|rc)[-._]?(\d{0,9})(?!\w)"
)
_AFTER = re.compile(r"[-._ ]?(?:p|pl|sp|patch|update|u)[-._]?(\d{1,9})(?!\w)")
_LETTER = re.compile(r"([a-z]{1,2})(?![a-z0-9])")
_RANK = {
    word: rank
    for rank, words in enumerate(
        (("dev", "snapshot", "canary"), ("alpha", "a"), ("beta", "b"), ("milestone", "m"))
    )
    for word in words
} | {"preview": 4, "pre": 4, "rc": 5}

# Release numbers, then what follows them: below zero comes before the release.
_Key = tuple[tuple[float, ...], tuple[float, ...]]
_RELEASE = (0.0,)


@dataclass(frozen=True, slots=True)
class Version:
    """The versions an announced number can mean: one, or all of a branch."""

    low: _Key
    high: _Key

    @property
    def is_partial(self) -> bool:
        return self.low != self.high


@lru_cache(maxsize=50_000)
def _key(text: str) -> _Key | None:
    """None for a numbering without numbers, such as the ``r22`` of NGINX Plus."""

    match = _VERSION.fullmatch(text.strip().lower())
    if match is None:
        return None
    numbers = [float(part) for part in match[1].split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers), _suffix(match[2])


def _suffix(text: str) -> tuple[float, ...]:
    # A lone letter is a patch of OpenSSL ("1.0.2k"); "a1" is an alpha version.
    if letter := _LETTER.match(text):
        letters = letter[1]
        return (2.0, float(len(letters)), *(float(ord(char)) for char in letters))
    if before := _BEFORE.match(text):
        return (-1.0, float(_RANK[before[1]]), float(before[2] or 0))
    if after := _AFTER.match(text):
        return (1.0, float(after[1]))
    # Something of a distribution, such as "-4ubuntu2.18". It says nothing here.
    return _RELEASE


def parse_version(text: str) -> Version | None:
    key = _key(text)
    if key is None:
        return None
    match = _VERSION.fullmatch(text.strip().lower())
    if match is None or match[1].count(".") >= 2 or key[1] != _RELEASE:
        return Version(key, key)
    parts = [float(part) for part in match[1].split(".")]
    return Version(key, ((*parts, inf), _RELEASE))


def readable(text: str) -> bool:
    return _key(text) is not None


def is_affected(version: Version, affected: VersionRange) -> bool:
    """Whether the range holds the version, or any version it can mean."""

    if affected.start is not None:
        start = _key(affected.start)
        if start is None or version.high < start:
            return False
        if version.high == start and not affected.start_included:
            return False
    if affected.end is not None:
        end = _key(affected.end)
        if end is None or version.low > end:
            return False
        if version.low == end and not affected.end_included:
            return False
    return True
