"""Domains below which anyone can register a name, from https://publicsuffix.org.

Mapping such a domain would reach thousands of strangers. The list is a copy in
this package, so the answer never depends on the network. To update it, replace
``data/public_suffix_list.dat`` (MPL 2.0, see its header) with the official file.
"""

from __future__ import annotations

from functools import lru_cache
from importlib.resources import files

from contracts.assessment import DiscoveryScope


@lru_cache(maxsize=1)
def _rules() -> tuple[frozenset[str], frozenset[str]]:
    """Return shared domains and the exceptions to wildcard rules, in ASCII form."""

    text = files("contracts").joinpath("data/public_suffix_list.dat").read_text(encoding="utf-8")
    shared: set[str] = set()
    exceptions: set[str] = set()
    for line in text.splitlines():
        rule = line.strip()
        if not rule or rule.startswith("//"):
            continue
        kind = exceptions if rule.startswith("!") else shared
        # ``*.ck`` makes ``ck`` itself shared too: everything below it is.
        name = rule.removeprefix("!").removeprefix("*.")
        if not name.isascii():
            name = name.encode("idna").decode("ascii")
        kind.add(name)
        if rule.startswith("*."):
            shared.add(f"*.{name}")
    return frozenset(shared), frozenset(exceptions)


def is_shared_domain(domain: str) -> bool:
    """True when strangers own names directly below ``domain`` (already normalized)."""

    shared, exceptions = _rules()
    if domain in exceptions:
        return False
    return domain in shared or f"*.{domain.partition('.')[2]}" in shared


def shared_root_domains(discovery: DiscoveryScope | None) -> list[str]:
    return [root for root in discovery.root_domains if is_shared_domain(root)] if discovery else []


def refuse_shared_root_domains(discovery: DiscoveryScope | None) -> DiscoveryScope | None:
    """For requests only. A recorded engagement must stay readable when the list
    grows; policy refuses its tools instead."""

    shared = shared_root_domains(discovery)
    if shared:
        raise ValueError(
            f"{', '.join(shared)}: anyone can register names below this domain, so it cannot be "
            "mapped. Name the domain you are authorized to assess, such as "
            f"example.{shared[0]}"
        )
    return discovery
