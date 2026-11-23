"""Offline regression tests for network calls outside the guarded HTTP path.

Every request in these tests either stops at RequestGuard or is served by an
httpx ``MockTransport``.  No DNS lookup, TCP connect or websocket handshake is
allowed: the fixtures turn those primitives into hard failures.
"""

from __future__ import annotations

import json
import socket
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest
import requests
from requests.hooks import dispatch_hook

from framework.adapters import open_redirect as open_redirect_module
from framework.adapters import ssrf as ssrf_module
from framework.adapters.vuln_base import VulnTestAdapter
from framework.ai.models import AIRequest
from framework.ai.providers.gemma import GemmaProvider
from framework.auth.providers.cdp import (
    CDPSessionProvider,
    assert_cdp_endpoint_allowed,
)
from framework.auth.replay_engine import ReplayEngine
from framework.auth.vault import SessionVault
from framework.core.llm_client import OpenAIProvider
from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import (
    OutOfScopeError,
    RequestGuard,
    guarded_httpx_async_client,
    guarded_httpx_client,
    reset_request_guard,
    set_request_guard,
)
from framework.governance.scope_validator import ScopeValidator
from framework.notifications.models import NotificationEvent, NotificationMessage, Severity
from framework.notifications.providers.telegram_provider import TelegramProvider
from framework.notifications.providers.webhook_provider import WebhookProvider
from framework.notifications.telegram import TelegramNotifier
from framework.session_recorder.recorder import SessionRecorder

SCOPE: dict[str, Any] = {
    "in_scope": ["trusted.test"],
    "out_of_scope": [],
    "validity": {"status": "ACTIVE"},
    "forbidden_techniques": [],
}


@pytest.fixture(autouse=True)
def guard(tmp_path: Path) -> Any:
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(SCOPE))
    set_request_guard(RequestGuard(ScopeValidator(path)))
    yield
    reset_request_guard()


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Any:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a real network primitive was called")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", forbidden)
    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", forbidden)
    return None


def _message() -> NotificationMessage:
    return NotificationMessage(
        event=NotificationEvent.BUG_FOUND,
        title="title",
        message="body",
        severity=Severity.HIGH,
        timestamp=datetime.now(timezone.utc),
    )


# ── Core guard coverage: out-of-scope, redirect, scheme, IP, IDN ────────


def test_out_of_scope_url_is_blocked_before_any_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def send(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("requests.Session.send must not be reached")

    monkeypatch.setattr(requests.Session, "send", send)
    with pytest.raises(OutOfScopeError, match="evil.test"):
        VulnTestAdapter()._make_request("https://evil.test/steal")


def test_vuln_adapter_keeps_tls_verification_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_request(self: requests.Session, **kwargs: Any) -> Any:
        captured.update(kwargs)
        response = requests.Response()
        response.status_code = 200
        response._content = b"ok"
        return response

    monkeypatch.setattr(requests.Session, "request", fake_request)
    status, _, _ = VulnTestAdapter()._make_request("https://trusted.test/")
    assert status == 200
    assert captured.get("verify") is True


def test_redirect_to_out_of_scope_is_blocked_on_the_second_hop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def fake_send(self: requests.Session, request: requests.PreparedRequest, **kwargs: Any) -> Any:
        seen.append(request.url)
        assert len(seen) == 1, "the redirect hop must never be sent"
        response = requests.Response()
        response.status_code = 302
        response.url = request.url
        response.headers["Location"] = "https://evil.test/steal"
        response.request = request
        response._content = b""
        return dispatch_hook("response", request.hooks, response, **kwargs)

    monkeypatch.setattr(requests.Session, "send", fake_send)
    with pytest.raises(OutOfScopeError, match="evil.test"):
        VulnTestAdapter()._make_request("https://trusted.test/start")
    assert seen == ["https://trusted.test/start"]


def test_non_http_schemes_are_refused() -> None:
    for url in ("file:///etc/passwd", "ftp://trusted.test/x", "ws://127.0.0.1:9222/devtools"):
        with pytest.raises(OutOfScopeError, match="non-HTTP|Unsupported"):
            VulnTestAdapter()._make_request(url)


def test_private_ip_literal_is_refused() -> None:
    for url in (
        "http://127.0.0.1:80",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://[::1]/",
        "http://127.1/",
        "http://0x7f000001/",
    ):
        with pytest.raises((OutOfScopeError, EgressBlocked)):
            VulnTestAdapter()._make_request(url)


def test_decoded_idn_host_is_not_confused_with_allowed_host() -> None:
    # The Cyrillic 'е' looks like ASCII 'e'; punycode and unicode spellings are
    # both checked against the scope, so neither may slip through.
    with pytest.raises(OutOfScopeError):
        VulnTestAdapter()._make_request("https://trusted.tеst/path")


def test_private_dns_answer_is_rejected_before_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(*args: Any, **kwargs: Any) -> Any:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(EgressBlocked, match="10.0.0.7"):
        with guarded_httpx_client() as client:
            client.get("https://trusted.test/")


@pytest.mark.asyncio
async def test_async_client_blocks_out_of_scope_and_redirects() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://evil.test/steal"})

    client = guarded_httpx_async_client(
        transport=httpx.MockTransport(handler), follow_redirects=True
    )
    try:
        with pytest.raises(OutOfScopeError, match="evil.test"):
            await client.get("https://trusted.test/start")
        with pytest.raises(OutOfScopeError, match="evil.test"):
            await client.get("https://evil.test/direct")
    finally:
        await client.aclose()
    assert seen == ["https://trusted.test/start"]


# ── Adapter-level bypasses ──────────────────────────────────────────────


def test_ssrf_redirect_following_is_guarded(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    metadata = "http://169.254.169.254/latest/meta-data/"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": metadata})

    monkeypatch.setattr(
        ssrf_module,
        "guarded_httpx_client",
        lambda **kwargs: httpx.Client(transport=httpx.MockTransport(handler), **kwargs),
    )
    final_url = ssrf_module.SSRFAdapter()._follow_redirects("https://trusted.test/fetch?url=x")
    assert final_url == metadata  # recorded as evidence, never contacted
    assert len(seen) == 1


def test_open_redirect_never_contacts_external_location(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://evil.test/steal"})

    monkeypatch.setattr(
        open_redirect_module,
        "guarded_httpx_client",
        lambda **kwargs: httpx.Client(transport=httpx.MockTransport(handler), **kwargs),
    )
    result = open_redirect_module.OpenRedirectAdapter()._test_redirect(
        "https://trusted.test/?url=x", "url"
    )
    assert result is not None and result.vulnerable
    assert len(seen) == 1  # the external Location was not followed


def test_open_redirect_target_outside_scope_is_not_sent(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("out-of-scope request reached the transport")

    monkeypatch.setattr(
        open_redirect_module,
        "guarded_httpx_client",
        lambda **kwargs: httpx.Client(transport=httpx.MockTransport(handler), **kwargs),
    )
    result = open_redirect_module.OpenRedirectAdapter()._test_redirect(
        "https://evil.test/?url=x", "url"
    )
    assert result is None


# ── Auth modules ────────────────────────────────────────────────────────


def test_replay_engine_refuses_out_of_scope_recordings() -> None:
    engine = ReplayEngine()
    request = engine.record_request("GET", "https://evil.test/api/orders?id=1")
    assert request.response_status == 0
    assert request.response_body == ""


def test_vault_validation_fails_closed_outside_scope() -> None:
    from framework.auth.models import SessionProfile

    vault = SessionVault()
    vault.add(SessionProfile(profile_id="p1", domain="evil.test", cookies={"s": "v"}))
    assert vault.validate("p1") is False


def test_cdp_http_and_websocket_endpoints_are_refused() -> None:
    with pytest.raises(ConnectionError, match="public profile"):
        import asyncio

        asyncio.run(CDPSessionProvider()._find_active_page())
    with pytest.raises((OutOfScopeError, EgressBlocked)):
        assert_cdp_endpoint_allowed("ws://127.0.0.1:9222/devtools/page/1")
    with pytest.raises((OutOfScopeError, EgressBlocked)):
        assert_cdp_endpoint_allowed("http://evil.test:9222/json")


@pytest.mark.asyncio
async def test_session_recorder_start_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    import websockets

    def connect(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("websocket handshake must not happen")

    monkeypatch.setattr(websockets, "connect", connect)
    with pytest.raises(ConnectionError, match="public profile"):
        await SessionRecorder().start()


# ── LLM and notification providers ──────────────────────────────────────


@pytest.mark.asyncio
async def test_llm_providers_are_fail_closed_outside_scope() -> None:
    gemma = GemmaProvider("gemma-test", api_key="dummy", base_url="https://evil.test")
    with pytest.raises(OutOfScopeError):
        await gemma.generate(AIRequest(prompt="ping"))
    assert await gemma.health() is False

    openai = OpenAIProvider(api_key="dummy", base_url="https://evil.test/v1")
    with pytest.raises(OutOfScopeError):
        await openai.generate(AIRequest(prompt="ping"))


@pytest.mark.asyncio
async def test_notification_providers_do_not_bypass_scope() -> None:
    message = _message()
    assert await WebhookProvider("https://evil.test/hook").send(message) is False
    assert await TelegramProvider(_telegram_config()).send(message) is False

    from framework.notifications.providers.discord_provider import DiscordProvider
    from framework.notifications.providers.matrix_provider import MatrixProvider
    from framework.notifications.providers.slack_provider import SlackProvider

    assert await SlackProvider("https://evil.test/hook").send(message) is False
    assert await DiscordProvider("https://evil.test/hook").send(message) is False
    assert await MatrixProvider("https://evil.test", "dummy", "!room:evil.test").send(message) is False


def test_legacy_telegram_notifier_is_fail_closed() -> None:
    from framework.notifications.config import NotificationConfig

    config = NotificationConfig(
        enabled=True,
        telegram_bot_token="dummy",
        telegram_chat_id="1",
    )
    assert TelegramNotifier(config).send_telegram("hello") is False


def _telegram_config() -> Any:
    from framework.notifications.config import NotificationConfig

    return NotificationConfig(
        enabled=True,
        telegram_bot_token="dummy",
        telegram_chat_id="1",
        retry_count=1,
        retry_delay_seconds=0,
    )
