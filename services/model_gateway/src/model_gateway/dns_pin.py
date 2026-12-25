"""Connection-time DNS validation and IP pinning for outbound provider HTTP calls.

Uses ``asyncio.get_running_loop().getaddrinfo`` rather than importing ``socket``
so ``model_gateway`` keeps all import-linter architecture contracts intact.

TLS certificate validation, hostname verification, and SNI are preserved by
rewriting only the transport target host to the validated IP literal while
setting the ``Host`` header and ``sni_hostname`` TLS extension to the original
hostname.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
AsyncResolver = Callable[[str, int], Awaitable[Sequence[str]]]

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
MAX_PROVIDER_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap


class UnsafeEndpointError(ValueError):
    """Raised when a provider URL or any of its resolved IPs is disallowed."""


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """Validated outbound request target pinned to a single resolved IP."""

    original_url: str
    pinned_url: str
    original_host: str
    pinned_ip: str
    port: int
    scheme: str
    host_header: str
    sni_hostname: str | None
    all_resolved_ips: tuple[str, ...]

    def apply_headers(self, headers: dict[str, str]) -> dict[str, str]:
        merged = dict(headers)
        merged["Host"] = self.host_header
        return merged

    def extensions(self) -> dict[str, str]:
        if self.sni_hostname is not None:
            return {"sni_hostname": self.sni_hostname}
        return {}


def is_explicit_loopback_host(host: str) -> bool:
    """Return True only when the configured host literal itself is loopback."""

    normalized = host.strip().lower().rstrip(".")
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _check_single_ip(ip: IPAddress, *, allow_loopback: bool) -> None:
    """Raise ``UnsafeEndpointError`` if ``ip`` is forbidden for outbound calls."""

    candidates: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        candidates.append(ip.ipv4_mapped)

    for cand in candidates:
        if cand.is_loopback:
            if not allow_loopback:
                raise UnsafeEndpointError(
                    "provider endpoint resolved to a disallowed loopback IP address"
                )
            continue
        if cand.is_link_local or cand.is_multicast or cand.is_unspecified or cand.is_reserved:
            raise UnsafeEndpointError(
                "provider endpoint resolved to a disallowed link-local, metadata, "
                "multicast, unspecified, or reserved IP address"
            )
        if isinstance(cand, ipaddress.IPv4Address) and cand in _CGNAT_NET:
            raise UnsafeEndpointError(
                "provider endpoint resolved to a disallowed shared/CGNAT IP address"
            )
        if cand.is_private or not cand.is_global:
            raise UnsafeEndpointError(
                "provider endpoint resolved to a disallowed private or non-global IP address"
            )


async def default_resolve_ips(host: str, port: int) -> list[str]:
    """Resolve ``host`` via the event loop's getaddrinfo without importing ``socket``."""

    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=0)
    seen: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0])
        if raw_ip not in seen:
            seen.append(raw_ip)
    return seen


def _format_ip_for_url(ip_str: str) -> str:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address):
        return f"[{ip.compressed}]"
    return ip.compressed


def _build_host_header(host: str, scheme: str, port: int) -> str:
    default_port = 443 if scheme == "https" else 80
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port == default_port:
        return formatted_host
    return f"{formatted_host}:{port}"


async def resolve_and_pin_url(
    url: str,
    *,
    resolver: AsyncResolver | None = None,
    allow_http_local: bool = True,
) -> PinnedTarget:
    """Validate ``url`` and its resolved IPs, returning a connection-pinned target.

    - Rejects any answer set where **even one** resolved IP is disallowed
      (prevents mixed public/private DNS responses).
    - Allows loopback IPs only when the URL host itself is explicitly loopback
      (e.g., ``localhost``, ``127.0.0.1``, ``::1``).
    - Rewrites only the connection target host to the validated IP literal while
      preserving ``Host`` and TLS ``sni_hostname`` for full cert verification.
    """

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeEndpointError("provider base_url must use https:// (or http:// localhost)")
    if parts.username is not None or parts.password is not None:
        raise UnsafeEndpointError("provider base_url must not contain embedded credentials")
    if parts.query or parts.fragment:
        raise UnsafeEndpointError("provider base_url must not contain a query string or fragment")
    host = parts.hostname
    if not host:
        raise UnsafeEndpointError("provider base_url must include a hostname or IP")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeEndpointError("provider base_url port is invalid") from exc

    explicit_loopback = is_explicit_loopback_host(host)
    if scheme == "http" and not (allow_http_local and explicit_loopback):
        raise UnsafeEndpointError(
            "remote provider base_url must use https:// (http:// is localhost-only)"
        )

    # Literal IP skips DNS lookup entirely, but is still strictly validated.
    literal_ip: IPAddress | None = None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        _check_single_ip(literal_ip, allow_loopback=explicit_loopback)
        resolved = [literal_ip.compressed]
    else:
        resolve_fn = resolver or default_resolve_ips
        raw_ips = list(await resolve_fn(host, port))
        if not raw_ips:
            raise UnsafeEndpointError(f"provider host {host!r} did not resolve to any IP address")
        validated: list[str] = []
        for raw in raw_ips:
            try:
                parsed = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise UnsafeEndpointError(
                    f"provider host {host!r} returned an invalid IP address"
                ) from exc
            _check_single_ip(parsed, allow_loopback=explicit_loopback)
            validated.append(parsed.compressed)
        resolved = validated

    chosen_ip = resolved[0]
    url_host = _format_ip_for_url(chosen_ip)
    default_port = 443 if scheme == "https" else 80
    netloc = url_host if port == default_port else f"{url_host}:{port}"
    path = parts.path or "/"
    pinned_url = f"{scheme}://{netloc}{path}"
    host_header = _build_host_header(host, scheme, port)
    sni_hostname = host if scheme == "https" and literal_ip is None else None

    return PinnedTarget(
        original_url=url,
        pinned_url=pinned_url,
        original_host=host,
        pinned_ip=chosen_ip,
        port=port,
        scheme=scheme,
        host_header=host_header,
        sni_hostname=sni_hostname,
        all_resolved_ips=tuple(resolved),
    )


def build_pinned_request(
    client: httpx.AsyncClient,
    method: str,
    target: PinnedTarget,
    *,
    headers: dict[str, str],
    json_payload: object | None = None,
) -> httpx.Request:
    """Construct an ``httpx.Request`` connecting to ``target.pinned_ip`` with SNI/Host intact."""

    kwargs: dict[str, object] = {
        "headers": target.apply_headers(headers),
        "extensions": target.extensions(),
    }
    if json_payload is not None:
        kwargs["json"] = json_payload
    return client.build_request(method, target.pinned_url, **kwargs)  # type: ignore[arg-type]
