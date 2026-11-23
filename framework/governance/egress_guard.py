"""Connection-level egress enforcement for adapter HTTP clients.

``RequestGuard`` validates URLs, but a hostile DNS answer can still point an
in-scope hostname at ``127.0.0.1`` or at a cloud metadata address.  A hostname
check performed before the request is therefore not sufficient: the address
that is actually connected to has to be checked as well.

This module provides:

* :func:`resolve_and_pin` — resolves a hostname, validates **every** returned
  address (A/AAAA, including CNAME results) and returns one vetted IP literal;
* :class:`GuardedHTTPTransport` — an ``httpx`` transport whose httpcore network
  backend connects to that vetted IP (SNI/Host/certificate still use the
  original hostname), so a second DNS answer cannot rebind the connection;
* :class:`GuardedHTTPAdapter` — the equivalent for ``requests``/urllib3.

No sockets are created at import time.  All DNS work happens at connect time,
on the same call that opens the connection.  Tests must use httpx
``MockTransport`` or monkeypatch the resolver; no external host is contacted.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from dataclasses import dataclass
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class OutOfScopeError(PermissionError):
    """Raised when a request or connection leaves the governance scope."""


class EgressBlocked(OutOfScopeError):
    """Raised when the actual destination address is forbidden."""


# Loopback, link-local (169.254.0.0/16 includes the cloud metadata address),
# RFC1918, CGNAT, shared/test/benchmark ranges, multicast, reserved, IPv6 ULA,
# IPv6 link-local/site-local, IPv6 documentation and IPv4-mapped addresses.
_DENY_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
        "2001:db8::/32",
        "::ffff:0:0/96",
        # IPv6 transition mechanisms embed an IPv4 destination in the IPv6
        # address.  A naive public-unicast check treats e.g. 2002:7f00:1:: as
        # global even though it tunnels to 127.0.0.1.  Fail closed for every
        # such prefix instead of trying to interpret the embedded address.
        "::/96",                # IPv4-compatible IPv6 (::a.b.c.d)
        "2002::/16",            # 6to4
        "2001:0000::/32",       # Teredo
        "64:ff9b::/96",         # NAT64 well-known prefix
        "64:ff9b:1::/48",       # NAT64 local-use prefix
    )
)


def assert_safe_ip(address: str) -> str:
    """Fail closed for any address that is not a public unicast address."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as exc:
        raise EgressBlocked(f"Invalid IP address returned by resolver: {address!r}") from exc

    # IPv4-mapped IPv6 (::ffff:127.0.0.1) must be judged as IPv4.
    mapped = getattr(parsed, "ipv4_mapped", None)
    if mapped is not None:
        parsed = mapped

    if (
        parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_private
        or parsed.is_multicast
        or parsed.is_reserved
        or parsed.is_unspecified
    ):
        raise EgressBlocked(f"Forbidden destination address: {address}")
    for network in _DENY_NETWORKS:
        if parsed.version == network.version and parsed in network:
            raise EgressBlocked(f"Forbidden destination address: {address} ({network})")
    return str(parsed)


def _ip_literal(host: str) -> str | None:
    """Recognise dotted, packed, decimal, octal and hex IPv4 literals plus IPv6."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        # inet_aton accepts legacy forms such as 127.1, 0177.0.0.1, 0x7f000001.
        return str(ipaddress.ip_address(socket.inet_aton(host)))
    except (OSError, ValueError, UnicodeError):
        return None


def canonicalize_host(host: str) -> tuple[str, str | None]:
    """Return ``(host_for_scope_check, host_for_resolution)``.

    IP literals, malformed/IDN-spoofed hosts and zone IDs are rejected here;
    unicode (IDN) hosts are converted to punycode for the resolver while the
    original unicode spelling is kept for the scope check.
    """
    if not host or len(host) > 253:
        raise EgressBlocked(f"Invalid hostname: {host!r}")
    # Do not normalise a trailing dot away: the resolver must use exactly the
    # host that the URL/SNI/Host header carries, otherwise the address that is
    # validated can differ from the address that is actually contacted.
    candidate = host
    if not candidate or "%" in candidate or "@" in candidate:
        raise EgressBlocked(f"Invalid hostname: {host!r}")

    if any(ord(char) > 127 for char in candidate):
        try:
            punycode = candidate.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise EgressBlocked(f"Invalid IDN hostname: {host!r}") from exc
    else:
        punycode = None

    ascii_form = punycode or candidate
    if len(ascii_form) > 253 or ".." in ascii_form:
        raise EgressBlocked(f"Invalid hostname: {host!r}")
    for label in ascii_form.split("."):
        if not label or len(label) > 63 or any(
            char not in "abcdefghijklmnopqrstuvwxyz0123456789-"
            for char in label.lower()
        ):
            raise EgressBlocked(f"Invalid hostname: {host!r}")
        if label.startswith("-") or label.endswith("-"):
            raise EgressBlocked(f"Invalid hostname: {host!r}")

    return candidate.lower(), punycode


def assert_safe_host(host: str) -> tuple[str, str | None]:
    """Reject direct IP literals and return the canonical/punycode host pair."""
    canonical, punycode = canonicalize_host(host)
    for candidate in (canonical, punycode):
        if candidate and _ip_literal(candidate) is not None:
            raise EgressBlocked(f"IP literals are not allowed as targets: {host!r}")
    return canonical, punycode


@dataclass(frozen=True)
class ResolvedAddress:
    """Result of the pre-connect resolution, kept for diagnostics/tests."""

    host: str
    port: int
    address: str
    addresses_checked: tuple[str, ...]


def resolve_and_pin(host: str, port: int) -> str:
    """Resolve ``host``, validate every A/AAAA answer, and return a pinned IP.

    Connecting to the returned IP literal (instead of letting the HTTP stack
    resolve the hostname a second time) is what closes the DNS rebinding window.
    CNAMEs are covered because getaddrinfo returns their final A/AAAA records.
    """
    canonical, punycode = assert_safe_host(host)
    resolution_name = punycode or canonical
    try:
        infos = socket.getaddrinfo(resolution_name, int(port), type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, ValueError, OverflowError) as exc:
        raise EgressBlocked(f"Cannot resolve {host!r}: {exc}") from exc

    if not infos:
        raise EgressBlocked(f"DNS returned no addresses for {host!r}")

    checked: list[str] = []
    for info in infos:
        sockaddr = info[4]
        address = sockaddr[0] if isinstance(sockaddr, (tuple, list)) and sockaddr else ""
        assert_safe_ip(str(address))
        checked.append(str(address))

    logger.debug("Egress guard pinned %s:%s -> %s", host, port, checked[0])
    return checked[0]


class GuardedSyncNetworkBackend:
    """httpcore backend that connects to the vetted IP, never to the hostname."""

    def __init__(self) -> None:
        import httpcore  # imported lazily: tests may stub transports only

        self._backend = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        address = resolve_and_pin(host, port)
        return self._backend.connect_tcp(
            address,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: Any = None) -> Any:
        raise EgressBlocked(f"Unix socket connections are not allowed: {path!r}")

    def sleep(self, seconds: float) -> None:
        self._backend.sleep(seconds)


def _create_ssl_context(verify: Any, cert: Any) -> Any:
    """Build the TLS context explicitly, never inheriting proxy environment trust."""
    try:
        from httpx._config import create_ssl_context
    except ImportError:  # pragma: no cover - older httpx
        import ssl

        def create_ssl_context(verify: Any = True, cert: Any = None, trust_env: bool = False) -> Any:
            context = ssl.create_default_context()
            if verify is False:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            return context

    return create_ssl_context(verify=verify, cert=cert, trust_env=False)


class GuardedHTTPTransport(httpx.HTTPTransport):
    """httpx transport with connection-level DNS rebinding protection.

    Proxies and UDS are refused: they would resolve or forward the destination
    outside of this guard, so they are not a supported egress path.
    """

    def __init__(
        self,
        *,
        verify: Any = True,
        cert: Any = None,
        http1: bool = True,
        http2: bool = False,
        limits: Any = httpx.Limits(),
        retries: int = 0,
        socket_options: Any = None,
    ) -> None:
        import httpcore

        super().__init__(
            verify=verify,
            cert=cert,
            trust_env=False,
            http1=http1,
            http2=http2,
            limits=limits,
            retries=retries,
            socket_options=socket_options,
        )
        self._pool = httpcore.ConnectionPool(
            ssl_context=_create_ssl_context(verify, cert),
            network_backend=GuardedSyncNetworkBackend(),
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=http1,
            http2=http2,
            retries=retries,
            socket_options=socket_options,
        )


class GuardedAsyncNetworkBackend:
    """Async httpcore backend that connects to the vetted IP, never the hostname."""

    def __init__(self) -> None:
        import httpcore  # imported lazily, mirroring the sync backend

        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        address = resolve_and_pin(host, port)
        return await self._backend.connect_tcp(
            address,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self, path: str, timeout: float | None = None, socket_options: Any = None
    ) -> Any:
        raise EgressBlocked(f"Unix socket connections are not allowed: {path!r}")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class GuardedAsyncHTTPTransport(httpx.AsyncHTTPTransport):
    """Async counterpart of :class:`GuardedHTTPTransport`.

    No ``proxy``/``uds`` arguments are accepted: every connection goes through
    :class:`GuardedAsyncNetworkBackend`, which re-resolves and pins the address
    at connect time.
    """

    def __init__(
        self,
        *,
        verify: Any = True,
        cert: Any = None,
        http1: bool = True,
        http2: bool = False,
        limits: Any = httpx.Limits(),
        retries: int = 0,
        socket_options: Any = None,
    ) -> None:
        import httpcore

        super().__init__(
            verify=verify,
            cert=cert,
            trust_env=False,
            http1=http1,
            http2=http2,
            limits=limits,
            retries=retries,
            socket_options=socket_options,
        )
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=_create_ssl_context(verify, cert),
            network_backend=GuardedAsyncNetworkBackend(),
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=http1,
            http2=http2,
            retries=retries,
            socket_options=socket_options,
        )


class _PinnedConnectionMixin:
    """For urllib3 connections: connect to the vetted IP, keep TLS SNI/host."""

    def _new_conn(self) -> Any:  # type: ignore[no-untyped-def]
        original = getattr(self, "_dns_host", None)
        try:
            self._dns_host = resolve_and_pin(str(self.host), int(self.port))
            return super()._new_conn()  # type: ignore[misc]
        finally:
            self._dns_host = original


class GuardedHTTPAdapter:
    """Factory for a requests HTTPAdapter with pinned connections.

    Defined as a factory (instead of importing requests at module scope) so
    this module stays importable in environments where requests is absent.
    """

    @staticmethod
    def create() -> Any:
        import requests.adapters

        class _GuardedAdapter(requests.adapters.HTTPAdapter):
            def get_connection_with_tls_context(
                self, request: Any, verify: Any, proxies: Any = None, cert: Any = None
            ) -> Any:
                from requests.utils import select_proxy

                if proxies and select_proxy(request.url, proxies):
                    raise EgressBlocked("Proxies are not supported by the egress guard")
                pool = super().get_connection_with_tls_context(
                    request, verify, proxies=None, cert=cert
                )
                base_cls = pool.ConnectionCls
                if not getattr(base_cls, "_egress_pinned", False):
                    pool.ConnectionCls = type(
                        f"Guarded{base_cls.__name__}",
                        (_PinnedConnectionMixin, base_cls),
                        {"_egress_pinned": True},
                    )
                return pool

        return _GuardedAdapter()
