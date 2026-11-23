"""Offline scope-bypass regression tests for every adapter family."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import requests
from requests.hooks import dispatch_hook

from framework.adapters import (
    CommandInjectionAdapter,
    DnsxAdapter,
    FfufAdapter,
    HttpxAdapter,
    KatanaAdapter,
    LFIAdapter,
    OOBDetectionAdapter,
    OpenRedirectAdapter,
    SQLiAdapter,
    SSTIAdapter,
    SSRFAdapter,
    SubfinderAdapter,
    XSSAdapter,
)
from framework.governance.active_tools_policy import check_active_subprocess_allowed
from framework.governance.request_guard import (
    OutOfScopeError,
    RequestGuard,
    reset_request_guard,
    set_request_guard,
)
from framework.governance.scope_validator import ScopeValidator
from framework.gql.adapter import GraphQLAdapter

SCOPE = {
    "in_scope": ["trusted.test"],
    "out_of_scope": ["admin.trusted.test"],
    "validity": {"status": "ACTIVE"},
    "allowed_ports": [443],
    "allowed_methods": ["GET", "HEAD", "POST"],
    "forbidden_techniques": [],
}

VULN_ADAPTERS = [
    SQLiAdapter,
    XSSAdapter,
    SSTIAdapter,
    LFIAdapter,
    SSRFAdapter,
    OpenRedirectAdapter,
    CommandInjectionAdapter,
    OOBDetectionAdapter,
]

SUBPROCESS_ADAPTERS = [
    SubfinderAdapter,
    DnsxAdapter,
    HttpxAdapter,
    KatanaAdapter,
    FfufAdapter,
]


@pytest.fixture
def guard(tmp_path: Path) -> RequestGuard:
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps(SCOPE))
    g = RequestGuard(ScopeValidator(scope_file))
    set_request_guard(g)
    yield g
    reset_request_guard()


def _redirect_send(location: str, seen: list[str]) -> Any:
    def fake_send(
        self: requests.Session, request: requests.PreparedRequest, **kwargs: Any
    ) -> requests.Response:
        seen.append(request.url or "")
        response = requests.Response()
        response.status_code = 302
        response.url = request.url
        response.headers["Location"] = location
        response.request = request
        response._content = b""
        return dispatch_hook("response", request.hooks, response, **kwargs)

    return fake_send


@pytest.mark.parametrize("adapter_cls", VULN_ADAPTERS)
@pytest.mark.parametrize(
    "redirect",
    ["https://evil.test/collect", "https://169.254.169.254/latest/meta-data/", "//evil.test/x"],
)
def test_vuln_adapters_block_out_of_scope_redirect_hops(
    adapter_cls: Any,
    redirect: str,
    tmp_path: Path,
    guard: RequestGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(requests.Session, "send", _redirect_send(redirect, seen))
    adapter = adapter_cls(artifacts_dir=str(tmp_path))
    with pytest.raises(OutOfScopeError):
        adapter._make_request("https://trusted.test/page?id=1", "GET")
    assert seen == ["https://trusted.test/page?id=1"]


@pytest.mark.parametrize("adapter_cls", VULN_ADAPTERS)
@pytest.mark.parametrize(
    "target",
    ["http://127.0.0.1/admin", "http://2130706433/admin", "https://admin.trusted.test/"],
)
def test_vuln_adapters_block_out_of_scope_first_hop(
    adapter_cls: Any,
    target: str,
    tmp_path: Path,
    guard: RequestGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(requests.Session, "send", _redirect_send("https://trusted.test/", seen))
    with pytest.raises(OutOfScopeError):
        adapter_cls(artifacts_dir=str(tmp_path))._make_request(target, "GET")
    assert seen == []


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.test/graphql",
        "https://127.0.0.1/graphql",
        "https://trusted.test:8080/graphql",
        "https://admin.trusted.test/graphql",
    ],
)
def test_graphql_adapter_blocks_out_of_scope_targets(
    target: str, tmp_path: Path, guard: RequestGuard
) -> None:
    result = GraphQLAdapter(artifacts_dir=str(tmp_path)).run(target)
    assert result.success is False
    assert "Scope violation" in (result.error or "")


def test_katana_js_collection_blocks_ip_literal(
    tmp_path: Path, guard: RequestGuard, monkeypatch: pytest.MonkeyPatch
) -> None:
    import framework.adapters.katana as katana_module

    artifact = tmp_path / "crawl.jsonl"
    artifact.write_text(
        json.dumps({"request": {"endpoint": "https://127.0.0.1/app.js"}}) + "\n"
    )
    seen: list[str] = []

    def fake_client(**kwargs: Any) -> Any:
        def handler(request: Any) -> Any:
            seen.append(str(request.url))
            return katana_module.httpx.Response(200, text="ok")

        return katana_module.guarded_httpx_client(transport=katana_module.httpx.MockTransport(handler))

    monkeypatch.setattr(katana_module, "guarded_httpx_client", fake_client)
    with pytest.raises(OutOfScopeError):
        KatanaAdapter(artifacts_dir=str(tmp_path))._collect_javascript_from_artifact(
            str(artifact), "https://127.0.0.1"
        )
    assert seen == []


def test_explicit_out_of_scope_overrides_broad_wildcard(guard: RequestGuard) -> None:
    """A wildcard in_scope entry must not re-enable an excluded subdomain."""
    verdict = guard.validator.validate_target("admin.trusted.test")
    assert verdict.out_of_scope is True
    assert verdict.in_scope is False
    assert verdict.is_valid is False


@pytest.mark.parametrize("adapter_cls", SUBPROCESS_ADAPTERS)
def test_subprocess_adapters_block_out_of_scope_targets(
    adapter_cls: Any, tmp_path: Path
) -> None:
    target = (
        "evil.test"
        if adapter_cls in (SubfinderAdapter, DnsxAdapter)
        else "https://evil.test"
    )
    decision = check_active_subprocess_allowed(adapter_cls.tool_name, target)
    assert decision.allowed is False
    result = adapter_cls(artifacts_dir=str(tmp_path)).run(target, timeout=1)
    assert result.success is False


MALFORMED_HTTP_TARGETS = [
    "https://trusted.test\\@evil.test/",
    "https://trusted.test%2eevil.test/",
    "https://trusted.test..",
    "https://trusted.test:9999/",
    "https://trusted.test@evil.test/",
    "http://[::1]/",
    "https://user:pass@169.254.169.254/",
]


@pytest.mark.parametrize("adapter_cls", VULN_ADAPTERS)
@pytest.mark.parametrize("target", MALFORMED_HTTP_TARGETS)
def test_vuln_adapters_block_malformed_first_hop(
    adapter_cls: Any,
    target: str,
    tmp_path: Path,
    guard: RequestGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []
    monkeypatch.setattr(requests.Session, "send", _redirect_send("https://trusted.test/", seen))
    with pytest.raises(OutOfScopeError):
        adapter_cls(artifacts_dir=str(tmp_path))._make_request(target, "GET")
    assert seen == []


@pytest.mark.parametrize("target", MALFORMED_HTTP_TARGETS)
def test_graphql_adapter_blocks_malformed_targets(
    target: str, tmp_path: Path, guard: RequestGuard
) -> None:
    result = GraphQLAdapter(artifacts_dir=str(tmp_path)).run(target)
    assert result.success is False
    assert "Scope violation" in (result.error or "")


def test_wildcard_scope_does_not_reenable_excluded_host(guard: RequestGuard) -> None:
    """Explicit out_of_scope wins even for a host matched by a broad wildcard."""
    verdict = guard.validator.validate_target("admin.trusted.test")
    assert verdict.in_scope is False
    assert verdict.out_of_scope is True
    assert verdict.is_valid is False


@pytest.mark.parametrize(
    "scope_patch",
    [
        {"paths": ["/admin"]},
        {"url_prefixes": ["https://trusted.test/admin"]},
        {"scope_paths": ["/private"]},
        {"allowed_paths": ["/secret"]},
        {"allowed_url_prefixes": ["https://trusted.test/admin"]},
        {"resource_paths": ["/private"]},
        {"path_level_scope": {"path_level_scope_supported": True}},
        {"active_scan": {"path_level_scope_supported": True}},
        {"in_scope": ["trusted.test/*"]},
    ],
)
def test_additional_path_scope_claims_fail_closed(
    scope_patch: dict[str, Any], tmp_path: Path
) -> None:
    """Any declaration of path-level scoping is an error, not a soft warning."""
    scope = {
        "in_scope": ["trusted.test"],
        "out_of_scope": [],
        "validity": {"status": "ACTIVE"},
        "forbidden_techniques": [],
        **scope_patch,
    }
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps(scope))
    validator = ScopeValidator(scope_file)
    verdict = validator.validate_target("trusted.test")
    assert verdict.path_scope_claimed is True
    assert verdict.is_valid is False
