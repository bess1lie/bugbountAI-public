"""Per-request scope enforcement for adapter HTTP clients.

The execution engine validates a task target before an adapter is called, but
adapters derive URLs and may follow redirects. Each real HTTP request — every
redirect hop included — must therefore be validated again right before it is
sent. This module plugs the existing :class:`ScopeValidator` into both the
``requests`` and ``httpx`` code paths used by adapters.
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx  # type: ignore

from framework.governance.egress_guard import (
    EgressBlocked,
    GuardedAsyncHTTPTransport,
    GuardedHTTPTransport,
    OutOfScopeError,
    assert_safe_host,
)
from framework.governance.scope_validator import ScopeValidator

logger = logging.getLogger(__name__)

_DEFAULT_SCOPE_PATH = Path(__file__).resolve().parents[2] / "governance" / "scope.json"

__all__ = [
    "EgressBlocked",
    "OutOfScopeError",
    "RequestGuard",
    "default_request_guard",
    "get_request_guard",
    "set_request_guard",
    "reset_request_guard",
    "guarded_httpx_client",
    "guard_httpx_client",
    "guarded_httpx_async_client",
    "guard_httpx_async_client",
]


@dataclass(frozen=True)
class RequestGuard:
    """Validates outbound URLs against the governance scope."""

    validator: ScopeValidator

    @classmethod
    def default(cls) -> RequestGuard:
        return cls(ScopeValidator(_DEFAULT_SCOPE_PATH))

    def check_url(self, url: str | httpx.URL, method: str | None = None) -> None:
        """Block a URL unless host, port, method and scope are all permitted.

        Host validation covers IDN/punycode spellings and rejects IP literals
        (including legacy decimal/octal/hex IPv4 forms).  The address that is
        actually connected to is validated separately by the guarded
        transports; this method is the URL-level half of the defence.
        """
        raw = str(url)
        try:
            parsed = urlparse(raw)
            host = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise OutOfScopeError(f"Out of scope: cannot parse URL {raw!r}: {exc}") from exc

        if not host or parsed.scheme not in ("http", "https"):
            raise OutOfScopeError(f"Out of scope: refusing non-HTTP request {raw!r}")

        try:
            canonical, punycode = assert_safe_host(host)
        except EgressBlocked as exc:
            raise OutOfScopeError(f"Out of scope request blocked: {exc} [url={raw}]") from exc

        effective_port = port or (443 if parsed.scheme == "https" else 80)
        verdicts = []
        for candidate in (canonical, punycode):
            if not candidate:
                continue
            verdict = self.validator.validate_connection(candidate, effective_port, method)
            if verdict.in_scope and verdict.is_valid:
                return
            verdicts.append(verdict)

        detail = "; ".join(err for v in verdicts for err in v.errors) or "not found in scope"
        raise OutOfScopeError(
            f"Out of scope request blocked: {host}:{effective_port} ({detail}) [url={raw}]"
        )

    def check_redirect(self, response_url: str, location: str) -> None:
        """Block a redirect before the next request is sent."""
        self.check_url(urljoin(response_url, location))

    def check_httpx_request(self, request: httpx.Request) -> None:
        """httpx request event hook — called for every request including redirects."""
        self.check_url(request.url, request.method)

    async def check_httpx_request_async(self, request: httpx.Request) -> None:
        """Awaitable variant for ``httpx.AsyncClient`` request event hooks."""
        self.check_httpx_request(request)

    def check_requests_response(self, response: Any, **kwargs: Any) -> None:
        """requests response hook — validates an imminent redirect hop."""
        response_url = str(getattr(response, "url", "") or "")
        method = getattr(getattr(response, "request", None), "method", None)
        if response_url:
            self.check_url(response_url, method)
        headers = getattr(response, "headers", None)
        location = headers.get("Location") if headers is not None else None
        if location and getattr(response, "is_redirect", False):
            self.check_url(urljoin(response_url, location), method)


@lru_cache(maxsize=1)
def default_request_guard() -> RequestGuard:
    return RequestGuard.default()


_guard_lock = threading.Lock()
_guard_override: RequestGuard | None = None


def get_request_guard() -> RequestGuard:
    with _guard_lock:
        return _guard_override or default_request_guard()


def set_request_guard(guard: RequestGuard | None) -> None:
    """Inject a guard (e.g. in tests or from a configured governance instance)."""
    global _guard_override
    with _guard_lock:
        _guard_override = guard


def reset_request_guard() -> None:
    set_request_guard(None)


def _install_guarded_transport(client: Any, *, async_mode: bool = False) -> None:
    """Replace a real HTTP transport with the connection-level guarded one.

    ``MockTransport`` is left alone (it opens no sockets, which is how offline
    tests exercise redirect handling).  Any other custom transport is refused:
    it could connect anywhere without passing through the egress guard.  This
    includes proxy/UDS transports recorded in ``_mounts`` by ``trust_env``.
    """
    if getattr(client, "_mounts", None):
        raise EgressBlocked("Mounted transports/proxies are not allowed in guarded clients")
    transport = getattr(client, "_transport", None)
    guarded_type: type = GuardedAsyncHTTPTransport if async_mode else GuardedHTTPTransport
    real_types: tuple[type, ...] = (
        (httpx.AsyncHTTPTransport,) if async_mode else (httpx.HTTPTransport,)
    )
    if isinstance(transport, httpx.MockTransport) or isinstance(transport, guarded_type):
        return
    if transport is None or isinstance(transport, real_types):
        client._transport = guarded_type()
        return
    raise EgressBlocked(f"Unsupported httpx transport in guarded client: {type(transport).__name__}")


def guarded_httpx_client(guard: RequestGuard | None = None, **kwargs: Any) -> httpx.Client:
    """Create an httpx.Client guarded at URL *and* actual-connection level."""
    active = guard or get_request_guard()
    hooks = dict(kwargs.pop("event_hooks", None) or {})
    request_hooks = list(hooks.get("request") or [])
    if active.check_httpx_request not in request_hooks:
        request_hooks.append(active.check_httpx_request)
    hooks["request"] = request_hooks
    # Proxy environment variables and UDS must not redirect traffic around the
    # guard (an explicit proxy would appear in _mounts and be refused below).
    kwargs["trust_env"] = False
    if "uds" in kwargs:
        raise EgressBlocked("Unix socket connections are not allowed in guarded clients")

    transport = kwargs.pop("transport", None)
    if isinstance(transport, httpx.MockTransport):
        kwargs["transport"] = transport
    elif transport is not None:
        raise EgressBlocked(
            f"Custom httpx transports are not allowed in guarded clients: {type(transport).__name__}"
        )
    client = httpx.Client(event_hooks=hooks, **kwargs)
    _install_guarded_transport(client)
    return client


def guard_httpx_client(client: httpx.Client, guard: RequestGuard | None = None) -> httpx.Client:
    """Attach the guard to a caller-supplied httpx.Client (idempotent)."""
    active = guard or get_request_guard()
    hooks = getattr(client, "_event_hooks", None)
    if not isinstance(hooks, dict):
        raise TypeError("Unsupported httpx client: no event_hooks support")
    request_hooks = hooks.setdefault("request", [])
    if active.check_httpx_request not in request_hooks:
        request_hooks.append(active.check_httpx_request)
    client._trust_env = False
    _install_guarded_transport(client)
    return client


def guarded_httpx_async_client(
    guard: RequestGuard | None = None, **kwargs: Any
) -> httpx.AsyncClient:
    """Create an ``httpx.AsyncClient`` guarded at URL *and* connection level."""
    active = guard or get_request_guard()
    hooks = dict(kwargs.pop("event_hooks", None) or {})
    request_hooks = list(hooks.get("request") or [])
    if active.check_httpx_request_async not in request_hooks:
        request_hooks.append(active.check_httpx_request_async)
    hooks["request"] = request_hooks
    kwargs["trust_env"] = False
    if "uds" in kwargs:
        raise EgressBlocked("Unix socket connections are not allowed in guarded clients")

    transport = kwargs.pop("transport", None)
    if isinstance(transport, httpx.MockTransport):
        kwargs["transport"] = transport
    elif transport is not None:
        raise EgressBlocked(
            f"Custom httpx transports are not allowed in guarded clients: {type(transport).__name__}"
        )
    client = httpx.AsyncClient(event_hooks=hooks, **kwargs)
    _install_guarded_transport(client, async_mode=True)
    return client


def guard_httpx_async_client(
    client: httpx.AsyncClient, guard: RequestGuard | None = None
) -> httpx.AsyncClient:
    """Attach the guard to a caller-supplied ``httpx.AsyncClient`` (idempotent)."""
    active = guard or get_request_guard()
    hooks = getattr(client, "_event_hooks", None)
    if not isinstance(hooks, dict):
        raise TypeError("Unsupported httpx client: no event_hooks support")
    request_hooks = hooks.setdefault("request", [])
    if active.check_httpx_request_async not in request_hooks:
        request_hooks.append(active.check_httpx_request_async)
    client._trust_env = False
    _install_guarded_transport(client, async_mode=True)
    return client
