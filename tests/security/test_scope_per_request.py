"""Per-request scope enforcement: no real network calls are made here."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import requests
from requests.hooks import dispatch_hook

from framework.adapters.katana import KatanaAdapter
from framework.adapters.vuln_base import VulnTestAdapter
from framework.governance.request_guard import (
    OutOfScopeError,
    RequestGuard,
    guard_httpx_async_client,
    guarded_httpx_async_client,
    guarded_httpx_client,
    reset_request_guard,
    set_request_guard,
)
from framework.governance.scope_validator import ScopeValidator
from framework.gql.adapter import GraphQLAdapter
from framework.gql.auth import analyze_auth
from framework.gql.discovery import discover_endpoints
from framework.gql.introspection import run_introspection

SCOPE = {
    "in_scope": ["trusted.test"],
    "out_of_scope": ["*.internal.trusted.test"],
    "validity": {"status": "ACTIVE"},
    "forbidden_techniques": [],
}


@pytest.fixture
def guard(tmp_path: Path):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps(SCOPE))
    g = RequestGuard(ScopeValidator(scope_file))
    set_request_guard(g)
    yield g
    reset_request_guard()


def _redirect_handler(seen: list[str], location: str = "https://evil.test/steal"):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": location}, request=request)

    return handler


class TestRequestGuard:
    def test_allows_in_scope_and_blocks_out_of_scope(self, guard: RequestGuard) -> None:
        guard.check_url("https://trusted.test/path?q=1")
        with pytest.raises(OutOfScopeError, match="evil.test"):
            guard.check_url("https://evil.test/steal")
        with pytest.raises(OutOfScopeError, match="non-HTTP"):
            guard.check_url("file:///etc/passwd")
        with pytest.raises(OutOfScopeError, match="cannot parse"):
            guard.check_url("http://[invalid/")

    def test_relative_redirect_is_resolved_before_check(self, guard: RequestGuard) -> None:
        guard.check_redirect("https://trusted.test/start", "/next?page=2")
        with pytest.raises(OutOfScopeError, match="evil.test"):
            guard.check_redirect("https://trusted.test/start", "//evil.test/steal")

    def test_subdomain_suffix_confusion_is_blocked(self, guard: RequestGuard) -> None:
        with pytest.raises(OutOfScopeError):
            guard.check_url("https://trusted.test.evil.test/")


class TestRequestsPath:
    def test_out_of_scope_redirect_is_blocked_before_next_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: RequestGuard
    ) -> None:
        seen: list[str] = []

        def fake_send(self: requests.Session, request: requests.PreparedRequest, **kwargs: Any):
            seen.append(request.url)
            resp = requests.Response()
            resp.status_code = 302
            resp.url = request.url
            resp.headers["Location"] = "https://evil.test/steal"
            resp.request = request
            resp._content = b""
            return dispatch_hook("response", request.hooks, resp, **kwargs)

        monkeypatch.setattr(requests.Session, "send", fake_send)
        adapter = VulnTestAdapter(artifacts_dir=str(tmp_path))

        with pytest.raises(OutOfScopeError, match="evil.test"):
            adapter._make_request("https://trusted.test/page?id=1")

        assert seen == ["https://trusted.test/page?id=1"]

    def test_in_scope_redirect_is_allowed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: RequestGuard
    ) -> None:
        seen: list[str] = []

        def fake_send(self: requests.Session, request: requests.PreparedRequest, **kwargs: Any):
            seen.append(request.url)
            redirected = request.copy()
            redirected.url = "https://trusted.test/next"
            first = requests.Response()
            first.status_code = 302
            first.url = request.url
            first.headers["Location"] = redirected.url
            first.request = request
            first._content = b""
            dispatch_hook("response", request.hooks, first, **kwargs)

            seen.append(redirected.url)
            resp = requests.Response()
            resp.status_code = 200
            resp.url = redirected.url
            resp.request = redirected
            resp._content = b"ok"
            return dispatch_hook("response", redirected.hooks, resp, **kwargs)

        monkeypatch.setattr(requests.Session, "send", fake_send)
        adapter = VulnTestAdapter(artifacts_dir=str(tmp_path))

        status, body, _ = adapter._make_request("https://trusted.test/start")

        assert status == 200
        assert body == "ok"
        assert seen == ["https://trusted.test/start", "https://trusted.test/next"]


class TestHttpxPath:
    def test_introspection_blocks_out_of_scope_redirect(self, guard: RequestGuard) -> None:
        seen: list[str] = []
        client = guarded_httpx_client(
            transport=httpx.MockTransport(_redirect_handler(seen)),
            follow_redirects=True,
            timeout=2,
        )
        try:
            with pytest.raises(OutOfScopeError, match="evil.test"):
                run_introspection("https://trusted.test/graphql", http_client=client)
        finally:
            client.close()

        assert seen == ["https://trusted.test/graphql"]

    def test_caller_supplied_client_is_guarded_too(self, guard: RequestGuard) -> None:
        seen: list[str] = []
        client = httpx.Client(
            transport=httpx.MockTransport(_redirect_handler(seen)),
            follow_redirects=True,
        )
        try:
            with pytest.raises(OutOfScopeError, match="evil.test"):
                analyze_auth("https://trusted.test/graphql", "Bearer x", http_client=client)
        finally:
            client.close()

        assert seen == ["https://trusted.test/graphql"]

    def test_discovery_propagates_scope_violation(self, guard: RequestGuard) -> None:
        seen: list[str] = []
        client = guarded_httpx_client(
            transport=httpx.MockTransport(_redirect_handler(seen)),
            follow_redirects=True,
            timeout=2,
        )
        try:
            with pytest.raises(OutOfScopeError, match="evil.test"):
                discover_endpoints("https://trusted.test", http_client=client)
        finally:
            client.close()

        assert len(seen) == 1

    def test_graphql_adapter_returns_safe_result_on_redirect(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: RequestGuard
    ) -> None:
        import framework.gql.adapter as gql_adapter_module

        seen: list[str] = []

        def fake_client(**kwargs: Any) -> httpx.Client:
            return guarded_httpx_client(
                transport=httpx.MockTransport(_redirect_handler(seen)),
                follow_redirects=kwargs.get("follow_redirects", True),
                timeout=kwargs.get("timeout", 2),
            )

        monkeypatch.setattr(gql_adapter_module, "guarded_httpx_client", fake_client)

        result = GraphQLAdapter(artifacts_dir=str(tmp_path)).run("https://trusted.test/graphql")

        assert result.success is False
        assert "Scope violation" in (result.error or "")
        assert "evil.test" in (result.error or "")
        assert seen == ["https://trusted.test/graphql"]

    def test_katana_js_download_blocks_out_of_scope_redirect(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: RequestGuard
    ) -> None:
        import framework.adapters.katana as katana_module

        seen: list[str] = []

        def fake_client(**kwargs: Any) -> httpx.Client:
            return guarded_httpx_client(
                transport=httpx.MockTransport(_redirect_handler(seen)),
                follow_redirects=kwargs.get("follow_redirects", True),
                timeout=kwargs.get("timeout", 2),
            )

        monkeypatch.setattr(katana_module, "guarded_httpx_client", fake_client)

        adapter = KatanaAdapter(artifacts_dir=str(tmp_path))
        with pytest.raises(OutOfScopeError, match="evil.test"):
            adapter._download_js("https://trusted.test/app.js")

        assert seen == ["https://trusted.test/app.js"]

    def test_katana_artifact_collection_does_not_swallow_violation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: RequestGuard
    ) -> None:
        artifact = tmp_path / "crawl.jsonl"
        artifact.write_text(
            json.dumps({"request": {"endpoint": "https://trusted.test/app.js"}}) + "\n"
        )

        def fake_download(self: KatanaAdapter, url: str) -> str | None:
            raise OutOfScopeError(f"Out of scope request blocked: {url}")

        monkeypatch.setattr(KatanaAdapter, "_download_js", fake_download)

        with pytest.raises(OutOfScopeError, match="trusted.test/app.js"):
            KatanaAdapter(artifacts_dir=str(tmp_path))._collect_javascript_from_artifact(
                str(artifact), "https://trusted.test"
            )


class TestMalformedUrls:
    """URL forms where urllib, httpx and requests disagree must fail closed."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://trusted.test\\@evil.test/",
            "https://trusted.test\\.evil.test/",
            "https://trusted.test%2eevil.test/",
            "https://trusted.test\\/evil.test/",
            "https://trusted.test%00.evil.test/",
            "https://trusted.test\t.evil.test/",
            "https://trusted.test\n.evil.test/",
            "https://trusted.test..",
            "https://[trusted.test]/",
            "https://trusted.test:99999/",
            "gopher://trusted.test/_",
            "file:///etc/passwd",
            "ftp://trusted.test/x",
        ],
    )
    def test_parser_differentials_are_rejected(self, guard: RequestGuard, url: str) -> None:
        with pytest.raises(OutOfScopeError):
            guard.check_url(url)

    def test_userinfo_cannot_hide_the_real_host(self, guard: RequestGuard) -> None:
        guard.check_url("https://user:pass@trusted.test/")
        with pytest.raises(OutOfScopeError, match="evil.test"):
            guard.check_url("https://trusted.test@evil.test/")

    def test_relative_redirect_keeps_scope(self, guard: RequestGuard) -> None:
        guard.check_redirect("https://trusted.test/a/b", "../c")
        with pytest.raises(OutOfScopeError):
            guard.check_redirect("https://trusted.test/a/b", "https://evil.test/c")


class TestAsyncHttpxPath:
    @pytest.mark.asyncio
    async def test_introspection_redirect_blocked_on_async_client(
        self, guard: RequestGuard
    ) -> None:
        seen: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})

        client = guarded_httpx_async_client(
            transport=httpx.MockTransport(handler), follow_redirects=True, timeout=2
        )
        try:
            with pytest.raises(OutOfScopeError, match="evil.test"):
                await client.get("https://trusted.test/start")
        finally:
            await client.aclose()
        assert seen == ["https://trusted.test/start"]

    @pytest.mark.asyncio
    async def test_caller_supplied_async_client_is_guarded(self, guard: RequestGuard) -> None:
        seen: list[str] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(302, headers={"Location": "//evil.test/steal"})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)
        try:
            guard_httpx_async_client(client)
            with pytest.raises(OutOfScopeError, match="evil.test"):
                await client.get("https://trusted.test/start")
        finally:
            await client.aclose()
        assert seen == ["https://trusted.test/start"]
