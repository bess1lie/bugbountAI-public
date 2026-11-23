from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from framework.auth.models import SessionProfile
from framework.auth.providers.cdp import (
    CDPSessionProvider,
    save_snapshot,
)


def _synthetic_jwt(payload: dict[str, Any]) -> str:
    """Build an obviously fake JWT at runtime (no secret-looking literals)."""
    import base64

    def encode(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{encode({'alg': 'none'})}.{encode(payload)}.fakesignature"


@pytest.fixture
def provider() -> CDPSessionProvider:
    return CDPSessionProvider(host="127.0.0.1", port=9222)


def test_cdp_extract_domain(provider: CDPSessionProvider) -> None:
    assert provider._extract_domain("https://1win.com/cabinet") == "1win.com"
    assert provider._extract_domain("http://example.com/path") == "example.com"
    assert provider._extract_domain("") == ""
    assert provider._extract_domain("noprotocol.com") == "noprotocol.com"


def test_extract_tokens_jwt_in_cookies() -> None:
    cookies = {
        "session": "abc",
        "access_token": _synthetic_jwt({"exp": 9999999999}),
    }
    tokens = CDPSessionProvider._extract_tokens(cookies, {}, {})
    assert tokens["access_token"] == cookies["access_token"]


def test_extract_tokens_jwt_in_local_storage() -> None:
    ls = {
        "access_token": _synthetic_jwt({"exp": 9999999999}),
    }
    tokens = CDPSessionProvider._extract_tokens({}, ls, {})
    assert tokens["access_token"] == ls["access_token"]


def test_extract_tokens_jwt_fallback() -> None:
    ls = {
        "idp_token": _synthetic_jwt({"exp": 9999999999}),
    }
    tokens = CDPSessionProvider._extract_tokens({}, ls, {})
    assert tokens["access_token"] == ls["idp_token"]


def test_extract_csrf_from_cookies() -> None:
    cookies = {"csrf_token": "abc123", "session": "xyz"}
    csrf = CDPSessionProvider._extract_csrf(cookies, {}, {})
    assert csrf == "abc123"


def test_extract_csrf_from_local_storage() -> None:
    ls = {"X-CSRF-Token": "def456"}
    csrf = CDPSessionProvider._extract_csrf({}, ls, {})
    assert csrf == "def456"


def test_extract_csrf_not_found() -> None:
    csrf = CDPSessionProvider._extract_csrf({"session": "x"}, {}, {})
    assert csrf == ""


def test_extract_api_keys_filters_noise() -> None:
    headers = {
        "X-API-Key": "secret123",
        "X-CSRFToken": "token",
        "X-Request-ID": "req-1",
        "X-Custom-Auth": "custom_val",
    }
    keys = CDPSessionProvider._extract_api_keys(headers)
    assert "X-API-Key" in keys
    assert "X-Custom-Auth" in keys
    assert "X-CSRFToken" not in keys
    assert "X-Request-ID" not in keys


@pytest.mark.asyncio
async def test_validate_session_valid(tmp_path: Path) -> None:
    profile = SessionProfile(
        profile_id="test",
        domain="example.com",
        cookies={"session": "abc"},
        is_valid=True,
    )
    with patch("framework.auth.providers.cdp.guarded_httpx_async_client") as mock_client:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_client.return_value.__aenter__.return_value.get.return_value = mock_resp

        valid = await CDPSessionProvider.validate_session(profile)
        assert valid is True


@pytest.mark.asyncio
async def test_validate_session_invalid(tmp_path: Path) -> None:
    profile = SessionProfile(
        profile_id="test",
        domain="example.com",
        cookies={"session": "abc"},
        is_valid=True,
    )
    with patch("framework.auth.providers.cdp.guarded_httpx_async_client") as mock_client:
        mock_resp = MagicMock()
        mock_resp.status_code = 401
        mock_client.return_value.__aenter__.return_value.get.return_value = mock_resp

        valid = await CDPSessionProvider.validate_session(profile)
        assert valid is False


@pytest.mark.asyncio
async def test_validate_session_error(provider: CDPSessionProvider) -> None:
    profile = SessionProfile(
        profile_id="test",
        domain="example.com",
        cookies={"session": "abc"},
    )
    with patch("framework.auth.providers.cdp.guarded_httpx_async_client") as mock_client:
        mock_client.return_value.__aenter__.return_value.get.side_effect = Exception("timeout")

        valid = await CDPSessionProvider.validate_session(profile)
        assert valid is False


@pytest.mark.asyncio
async def test_save_snapshot(tmp_path: Path) -> None:
    import framework.auth.providers.cdp as cdp_mod
    cdp_mod.SNAPSHOT_DIR = tmp_path / "snapshots"

    profile = SessionProfile(
        profile_id="test_user",
        domain="example.com",
        cookies={"session": "abc"},
        headers={"User-Agent": "test"},
        tokens={"access_token": "jwt"},
        local_storage={"key": "val"},
        session_storage={},
        api_keys={"X-API-Key": "secret"},
        csrf_token="csrf123",
    )

    snap_dir = await save_snapshot(profile)
    assert snap_dir.exists()
    assert (snap_dir / "cookies.json").exists()
    assert (snap_dir / "localStorage.json").exists()
    assert (snap_dir / "sessionStorage.json").exists()
    assert (snap_dir / "headers.json").exists()
    assert (snap_dir / "tokens.json").exists()
    assert (snap_dir / "metadata.json").exists()

    data = json.loads((snap_dir / "cookies.json").read_text())
    assert data["session"] == "abc"
