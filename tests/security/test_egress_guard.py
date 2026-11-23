"""Offline tests for connection-level scope enforcement (no real DNS/network)."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import httpx
import pytest
import requests

from framework.governance.egress_guard import (
    EgressBlocked,
    GuardedAsyncHTTPTransport,
    GuardedAsyncNetworkBackend,
    GuardedHTTPAdapter,
    GuardedHTTPTransport,
    GuardedSyncNetworkBackend,
    assert_safe_host,
    assert_safe_ip,
    canonicalize_host,
    resolve_and_pin,
)
from framework.governance.request_guard import (
    OutOfScopeError,
    RequestGuard,
    guard_httpx_async_client,
    guarded_httpx_async_client,
    guarded_httpx_client,
    guard_httpx_client,
    reset_request_guard,
    set_request_guard,
)
from framework.governance.scope_validator import ScopeValidator

BASE_SCOPE: dict[str, Any] = {
    "in_scope": ["trusted.test"],
    "out_of_scope": [],
    "validity": {"status": "ACTIVE"},
    "forbidden_techniques": [],
}


def make_guard(tmp_path: Path, **overrides: Any) -> RequestGuard:
    scope = {**BASE_SCOPE, **overrides}
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(scope))
    guard = RequestGuard(ScopeValidator(path))
    set_request_guard(guard)
    return guard


@pytest.fixture(autouse=True)
def _reset_guard() -> Any:
    yield
    reset_request_guard()


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "127.1",
        "169.254.169.254",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "198.18.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_forbidden_addresses(address: str) -> None:
    with pytest.raises(EgressBlocked):
        assert_safe_ip(address)


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "93.184.215.14", "2001:4860:4860::8888"])
def test_public_addresses_allowed(address: str) -> None:
    assert assert_safe_ip(address) == address


@pytest.mark.parametrize(
    "address",
    [
        "2002:7f00:1::",           # 6to4 -> 127.0.0.1
        "2002:a9fe:a9fe::",        # 6to4 -> metadata
        "2001:0000::1",            # Teredo
        "::8.8.8.8",               # IPv4-compatible, not IPv4-mapped
        "64:ff9b::7f00:1",         # NAT64
        "64:ff9b:1::1",            # NAT64 local-use
    ],
)
def test_ipv4_transition_addresses_are_blocked(address: str) -> None:
    """Transition prefixes embed an IPv4 target; never treat them as public."""
    with pytest.raises(EgressBlocked):
        assert_safe_ip(address)


def test_ipv4_mapped_public_is_allowed_and_mapped_private_blocked() -> None:
    # The mapped prefix is stripped before judging the embedded IPv4 address.
    assert assert_safe_ip("::ffff:8.8.8.8") == "8.8.8.8"
    with pytest.raises(EgressBlocked):
        assert_safe_ip("::ffff:192.168.1.1")


def test_all_aaaa_and_a_answers_are_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A public A answer must not mask a private AAAA answer (or vice versa).
    def fake(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fc00::1", port, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    with pytest.raises(EgressBlocked, match="fc00::1"):
        resolve_and_pin("trusted.test", 443)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/admin",
        "http://2130706433/admin",
        "http://0x7f000001/admin",
        "http://0177.0.0.1/admin",
        "http://127.1/admin",
        "https://[::1]/admin",
        "http://169.254.169.254/latest/meta-data/",
        "https://[fc00::1]/admin",
        "https://[fe80::1%25eth0]/admin",
        "file:///etc/passwd",
    ],
)
def test_ip_literals_and_non_http_schemes_blocked(url: str, tmp_path: Path) -> None:
    guard = make_guard(tmp_path)
    with pytest.raises(OutOfScopeError):
        guard.check_url(url)


def _getaddrinfo(entries: list[str]) -> Any:
    def fake(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port)))
            for ip in entries
        ]

    return fake


def test_all_dns_answers_are_checked_cname_chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A CNAME may resolve to a public address and a metadata address.  One
    # unsafe answer is enough to fail closed.
    monkeypatch.setattr(
        socket, "getaddrinfo", _getaddrinfo(["93.184.215.14", "169.254.169.254"])
    )
    with pytest.raises(EgressBlocked, match="169.254.169.254"):
        resolve_and_pin("trusted.test", 443)


def test_resolve_and_pin_returns_public_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo(["93.184.215.14"]))
    assert resolve_and_pin("trusted.test", 443) == "93.184.215.14"


def test_backend_connects_to_pinned_ip_not_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpcore

    answers = iter([["93.184.215.14"], ["169.254.169.254"]])
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: _getaddrinfo(next(answers))(host, port, **kwargs),
    )
    connected: list[str] = []

    def fake_connect(self: Any, host: str, port: int, **kwargs: Any) -> str:
        connected.append(host)
        return "sentinel-stream"

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", fake_connect)

    backend = GuardedSyncNetworkBackend()
    assert backend.connect_tcp("trusted.test", 443) == "sentinel-stream"
    # The address selected by the first resolution is used even though a
    # second (malicious) DNS answer would have followed — no rebind window.
    assert connected == ["93.184.215.14"]


def test_unix_socket_connections_refused() -> None:
    with pytest.raises(EgressBlocked):
        GuardedSyncNetworkBackend().connect_unix_socket("/var/run/docker.sock")


def test_guarded_httpx_client_installs_guarded_transport() -> None:
    client = guarded_httpx_client()
    try:
        assert isinstance(client._transport, GuardedHTTPTransport)
        assert isinstance(client._transport._pool._network_backend, GuardedSyncNetworkBackend)
        assert client._trust_env is False
    finally:
        client.close()


def test_guarded_httpx_client_rejects_custom_transport() -> None:
    with pytest.raises(EgressBlocked):
        guarded_httpx_client(transport=httpx.HTTPTransport())


def test_guarded_httpx_client_accepts_mock_transport(tmp_path: Path) -> None:
    make_guard(tmp_path)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, text="ok")

    client = guarded_httpx_client(transport=httpx.MockTransport(handler))
    try:
        assert client.get("https://trusted.test/").status_code == 200
    finally:
        client.close()
    assert seen == ["https://trusted.test/"]


def test_requests_adapter_pins_ip_without_real_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib3.util.connection as u3conn

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo(["93.184.215.14"]))
    connected: list[str] = []

    def fake_create_connection(address: Any, *args: Any, **kwargs: Any) -> str:
        connected.append(str(address[0]))
        return "sentinel-socket"

    monkeypatch.setattr(u3conn, "create_connection", fake_create_connection)

    adapter = GuardedHTTPAdapter.create()
    request = requests.Request("GET", "http://trusted.test/path").prepare()
    pool = adapter.get_connection_with_tls_context(request, verify=False)
    connection = pool._new_conn()
    # pool._new_conn() constructs the connection; connect() opens the socket.
    connection.connect()
    assert connected == ["93.184.215.14"]
    assert pool.ConnectionCls.__name__.startswith("Guarded")


def test_requests_adapter_blocks_private_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib3.util.connection as u3conn

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo(["10.0.0.7"]))
    monkeypatch.setattr(u3conn, "create_connection", lambda *a, **k: None)

    adapter = GuardedHTTPAdapter.create()
    request = requests.Request("GET", "http://trusted.test/path").prepare()
    pool = adapter.get_connection_with_tls_context(request, verify=False)
    with pytest.raises(EgressBlocked):
        pool._new_conn().connect()


def test_requests_adapter_refuses_proxies() -> None:
    adapter = GuardedHTTPAdapter.create()
    request = requests.Request("GET", "https://trusted.test/path").prepare()
    with pytest.raises(EgressBlocked):
        adapter.get_connection_with_tls_context(
            request, verify=False, proxies={"https": "http://proxy.internal:3128"}
        )


def test_idn_punycode_forms(tmp_path: Path) -> None:
    unicode_host = "l\u0430b.trusted.test"  # Cyrillic 'a' in place of Latin 'a'
    canonical, punycode = canonicalize_host(unicode_host)
    assert canonical == unicode_host
    assert punycode and punycode.startswith("xn--")
    with pytest.raises(EgressBlocked):
        assert_safe_host(unicode_host + "%evil")

    # The scope may list either spelling; the guard checks both.
    guard = make_guard(tmp_path, in_scope=[punycode])
    guard.check_url(f"https://{unicode_host}/")


def test_port_and_method_restrictions(tmp_path: Path) -> None:
    guard = make_guard(
        tmp_path, allowed_ports=[443], allowed_methods=["GET", "HEAD"]
    )
    guard.check_url("https://trusted.test/", method="GET")
    with pytest.raises(OutOfScopeError):
        guard.check_url("http://trusted.test/", method="GET")
    with pytest.raises(OutOfScopeError):
        guard.check_url("https://trusted.test/", method="POST")


@pytest.mark.parametrize(
    "scope_patch",
    [
        {"in_scope": ["trusted.test/api/*"]},
        {"path_level_scope": {"supported": True}},
        {"scope_granularity": "path"},
        {"in_scope_paths": ["/admin"]},
    ],
)
def test_path_level_scope_fails_closed(scope_patch: dict[str, Any], tmp_path: Path) -> None:
    guard = make_guard(tmp_path, **scope_patch)
    verdict = guard.validator.validate_target("trusted.test")
    assert verdict.path_scope_claimed is True
    assert verdict.is_valid is False
    with pytest.raises(OutOfScopeError):
        guard.check_url("https://trusted.test/anything")


# ── DNS rebinding / SNI invariants ───────────────────────────────


def test_requests_adapter_keeps_original_host_for_sni_and_host_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pinning changes only the socket address, never the logical host."""
    import urllib3.util.connection as u3conn

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo(["93.184.215.14"]))
    connected: list[str] = []
    monkeypatch.setattr(
        u3conn,
        "create_connection",
        lambda address, *a, **k: connected.append(str(address[0])) or "socket",
    )
    adapter = GuardedHTTPAdapter.create()
    request = requests.Request("GET", "http://trusted.test/path").prepare()
    pool = adapter.get_connection_with_tls_context(request, verify=True)
    connection = pool._new_conn()
    connection.connect()
    assert connected == ["93.184.215.14"]
    assert connection.host == "trusted.test"


def test_no_second_hostname_resolution_between_check_and_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every getaddrinfo call must be for the hostname or for a pinned IP literal."""
    import httpcore

    lookups: list[str] = []

    def tracking_getaddrinfo(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        lookups.append(host)
        if host == "trusted.test":
            return _getaddrinfo(["93.184.215.14"])(host, port, **kwargs)
        raise AssertionError(f"Unexpected second hostname resolution: {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", tracking_getaddrinfo)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", lambda *a, **k: "stream")

    backend = GuardedSyncNetworkBackend()
    backend.connect_tcp("trusted.test", 443)
    assert lookups == ["trusted.test"]


# ── httpx async transport ────────────────────────────────────────


@pytest.mark.asyncio
async def test_async_backend_pins_ip_without_rebinding(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter([["93.184.215.14"], ["169.254.169.254"]])
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: _getaddrinfo(next(answers))(host, port, **kwargs),
    )
    connected: list[str] = []

    async def fake_connect(self: Any, host: str, port: int, **kwargs: Any) -> str:
        connected.append(host)
        return "async-stream"

    monkeypatch.setattr("httpcore.AnyIOBackend.connect_tcp", fake_connect)
    backend = GuardedAsyncNetworkBackend()
    assert await backend.connect_tcp("trusted.test", 443) == "async-stream"
    assert connected == ["93.184.215.14"]


@pytest.mark.asyncio
async def test_async_backend_refuses_unix_socket() -> None:
    with pytest.raises(EgressBlocked):
        await GuardedAsyncNetworkBackend().connect_unix_socket("/var/run/docker.sock")


@pytest.mark.asyncio
async def test_guarded_async_client_installs_guarded_transport() -> None:
    client = guarded_httpx_async_client()
    try:
        assert isinstance(client._transport, GuardedAsyncHTTPTransport)
        assert isinstance(client._transport._pool._network_backend, GuardedAsyncNetworkBackend)
        assert client._trust_env is False
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_guarded_async_client_rejects_custom_transport() -> None:
    with pytest.raises(EgressBlocked):
        guarded_httpx_async_client(transport=httpx.AsyncHTTPTransport())


@pytest.mark.asyncio
async def test_guarded_async_client_accepts_mock_transport(tmp_path: Path) -> None:
    make_guard(tmp_path)
    seen: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, text="ok")

    client = guarded_httpx_async_client(transport=httpx.MockTransport(handler))
    try:
        response = await client.get("https://trusted.test/")
        assert response.status_code == 200
    finally:
        await client.aclose()
    assert seen == ["https://trusted.test/"]


@pytest.mark.asyncio
async def test_caller_supplied_async_client_is_guarded(tmp_path: Path) -> None:
    make_guard(tmp_path)
    seen: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, text="ok")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        guard_httpx_async_client(client)
        assert (await client.get("https://trusted.test/")).status_code == 200
        with pytest.raises(OutOfScopeError):
            await client.get("https://evil.test/")
    finally:
        await client.aclose()
    assert seen == ["https://trusted.test/"]


def test_proxy_mounts_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A client created with env proxies cannot be silently re-guarded."""
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.internal:3128")
    client = httpx.Client()
    try:
        assert client._mounts
        with pytest.raises(EgressBlocked, match="Mounted transports"):
            guard_httpx_client(client)
    finally:
        client.close()


def test_guarded_client_ignores_proxy_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal:3128")
    client = guarded_httpx_client()
    try:
        assert client._trust_env is False
        assert not client._mounts
        assert isinstance(client._transport, GuardedHTTPTransport)
    finally:
        client.close()


def test_explicit_proxy_and_uds_arguments_are_refused() -> None:
    with pytest.raises(EgressBlocked):
        guarded_httpx_client(proxy="http://proxy.internal:3128")
    with pytest.raises(EgressBlocked):
        guarded_httpx_client(uds="/var/run/docker.sock")


@pytest.mark.asyncio
async def test_explicit_async_proxy_and_uds_arguments_are_refused() -> None:
    with pytest.raises(EgressBlocked):
        guarded_httpx_async_client(proxy="http://proxy.internal:3128")
    with pytest.raises(EgressBlocked):
        guarded_httpx_async_client(uds="/var/run/docker.sock")
