from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import websockets
from framework.auth.models import SessionProfile
from framework.auth.providers.base import BaseSessionProvider
from framework.core.audit_utils import log_creation
from framework.governance.egress_guard import EgressBlocked, assert_safe_host
from framework.governance.request_guard import (
    OutOfScopeError,
    get_request_guard,
    guarded_httpx_client,
    guarded_httpx_async_client,
)
from framework.paths import get_snapshots_dir


logger = logging.getLogger(__name__)

CDP_HOST = "127.0.0.1"
CDP_PORT = 9222
SNAPSHOT_DIR = get_snapshots_dir()

CDP_DISABLED_REASON = (
    "CDP endpoints are disabled in the public profile: a local debug port or a "
    "browser-supplied websocket URL is outside the governance scope and cannot "
    "be reached through RequestGuard"
)


def assert_cdp_endpoint_allowed(url: str) -> None:
    """Fail closed for CDP HTTP/websocket endpoints before any socket is opened.

    ``websockets.connect`` does not pass through the guarded httpx transports,
    so websocket targets need an explicit URL/host check.  IP literals (the
    usual ``127.0.0.1:9222``) are rejected by :func:`assert_safe_host`; named
    hosts still have to pass the configured campaign scope.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("ws", "wss", "http", "https") or not parsed.hostname:
        raise OutOfScopeError(f"Refusing unsupported CDP endpoint: {url!r}")
    assert_safe_host(parsed.hostname)
    # Use a neutral https URL for the scope check: the real URL can embed a
    # token and must not be echoed into error messages or logs.
    get_request_guard().check_url(f"https://{parsed.hostname}{parsed.path or '/'}", "GET")


class CDPSessionProvider(BaseSessionProvider):
    """CDP-based session provider.

    Connects to an already-running Chromium via Chrome DevTools Protocol.
    No new browser windows or tabs are opened.

    Requirements:
      - Chrome/Chromium started with ``--remote-debugging-port=9222``
      - Browser has at least one page open on the target domain
    """

    def __init__(self, host: str = CDP_HOST, port: int = CDP_PORT):
        self._host = host
        self._port = port
        self._msg_id = 0

    async def extract(
        self,
        domain: str | None = None,
        profile_id: str = "default",
    ) -> SessionProfile:
        page = await self._find_active_page(domain)
        ws_url = page["webSocketDebuggerUrl"]
        page_url = page.get("url", "")
        auto_domain = domain or self._extract_domain(page_url)
        if not auto_domain:
            raise ValueError(
                "Could not determine domain from active tab. "
                "Specify --domain or open a page on the target domain first."
            )

        try:
            assert_cdp_endpoint_allowed(ws_url)
        except (OutOfScopeError, EgressBlocked) as exc:
            raise ConnectionError(f"{CDP_DISABLED_REASON}: {exc}") from exc

        async with websockets.connect(ws_url, max_size=2 ** 20) as ws:
            # 1. Cookies
            cookies = await self._cdp_call(ws, "Network.getCookies")
            cookie_dict: dict[str, str] = {}
            for c in cookies.get("cookies", []):
                name = c.get("name", "")
                value = c.get("value", "")
                if name and value:
                    cookie_dict[name] = value

            # 2. localStorage
            local_storage = await self._eval_json(
                ws, "JSON.stringify(window.localStorage)"
            )

            # 3. sessionStorage
            session_storage = await self._eval_json(
                ws, "JSON.stringify(window.sessionStorage)"
            )

            # 4. User-Agent
            user_agent = await self._eval_str(
                ws, "navigator.userAgent"
            )

            # 5. Auth headers from meta tags
            auth_headers = await self._capture_meta_headers(ws)

        # 6. Token extraction (cookie → localStorage → sessionStorage)
        tokens = self._extract_tokens(cookie_dict, local_storage, session_storage)

        # 7. CSRF token
        csrf_token = self._extract_csrf(cookie_dict, local_storage, session_storage)

        # 8. API keys
        api_keys = self._extract_api_keys(auth_headers)

        profile = SessionProfile(
            profile_id=profile_id,
            domain=auto_domain,
            cookies=cookie_dict,
            headers={
                "User-Agent": user_agent,
                **auth_headers,
            },
            tokens=tokens,
            api_keys=api_keys,
            csrf_token=csrf_token,
            local_storage=local_storage,
            session_storage=session_storage,
            role="user",
            metadata={
                "source": f"cdp:{self._host}:{self._port}",
                "page_url": page_url,
                "imported_at": datetime.now(timezone.utc).isoformat(),
                "auto_domain": auto_domain,
            },
        )

        # 9. Auto-validate
        valid = await self.validate_session(profile)
        profile.is_valid = valid
        profile.last_validated = datetime.now(timezone.utc).isoformat()
        log_creation("SessionProfile", profile_id, "CDPSessionProvider")

        logger.info(
            "CDP: extracted %d cookies, %d ls keys, %d ss keys for %s "
            "valid=%s",
            len(cookie_dict),
            len(local_storage),
            len(session_storage),
            auto_domain,
            valid,
        )
        return profile

    async def _find_active_page(self, domain: str | None = None) -> dict[str, Any]:
        url = f"http://{self._host}:{self._port}/json"
        try:
            assert_cdp_endpoint_allowed(url)
            with guarded_httpx_client(timeout=5) as client:
                resp = client.get(url)
                resp.raise_for_status()
                pages = resp.json()
        except (OutOfScopeError, EgressBlocked) as exc:
            raise ConnectionError(f"{CDP_DISABLED_REASON}: {exc}") from exc

        if domain:
            for p in pages:
                pd = self._extract_domain(p.get("url", ""))
                if pd and domain in pd:
                    return p

        for p in pages:
            if p.get("type") == "page":
                return p

        raise ConnectionError(
            f"No page targets found at {url}. "
            "Make sure Chrome is running with --remote-debugging-port={self._port}"
        )

    async def _cdp_call(
        self, ws: Any, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self._msg_id += 1
        msg = {"id": self._msg_id, "method": method}
        if params:
            msg["params"] = params
        await ws.send(json.dumps(msg))

        while True:
            raw = await ws.recv()
            data = json.loads(raw)
            if "id" in data and data["id"] == self._msg_id:
                return data.get("result", {})
            # Events are silently drained

    async def _eval_json(self, ws: Any, expr: str) -> dict[str, Any]:
        result = await self._cdp_call(
            ws,
            "Runtime.evaluate",
            {"expression": expr, "returnByValue": True},
        )
        if result.get("exceptionDetails"):
            return {}
        val = result.get("result", {}).get("value", "{}")
        try:
            return json.loads(val) if isinstance(val, str) else val
        except (json.JSONDecodeError, TypeError):
            return {}

    async def _eval_str(self, ws: Any, expr: str) -> str:
        result = await self._cdp_call(
            ws,
            "Runtime.evaluate",
            {"expression": expr, "returnByValue": True},
        )
        if result.get("exceptionDetails"):
            return ""
        val = result.get("result", {}).get("value", "")
        return str(val) if val else ""

    async def _capture_meta_headers(self, ws: Any) -> dict[str, str]:
        result = await self._cdp_call(
            ws,
            "Runtime.evaluate",
            {
                "expression": """
                    JSON.stringify(
                        Array.from(document.querySelectorAll('meta'))
                            .filter(m => {
                                const n = (m.getAttribute('name') || '').toLowerCase();
                                return n.includes('csrf') || n.includes('token') ||
                                       n.includes('auth') || n.includes('api');
                            })
                            .reduce((acc, m) => {
                                const name = m.getAttribute('name') || '';
                                const content = m.getAttribute('content') || '';
                                if (name && content) acc['X-' + name] = content;
                                return acc;
                            }, {})
                    )
                """,
                "returnByValue": True,
            },
        )
        if result.get("exceptionDetails"):
            return {}
        try:
            val = result.get("result", {}).get("value", "{}")
            return json.loads(val) if isinstance(val, str) else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    @staticmethod
    def _extract_tokens(
        cookies: dict[str, str],
        local_storage: dict[str, Any],
        session_storage: dict[str, Any],
    ) -> dict[str, str]:
        tokens: dict[str, str] = {}
        jwt_pat = re.compile(
            r"eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+"
        )

        for source in (cookies, local_storage, session_storage):
            for key in ("access_token", "refresh_token", "id_token", "token"):
                val = source.get(key)
                if val and isinstance(val, str):
                    if key not in tokens:
                        tokens[key] = val

        # Fallback: scan all values for JWT
        if "access_token" not in tokens:
            for source in (cookies, local_storage, session_storage):
                for k, v in source.items():
                    if isinstance(v, str) and jwt_pat.match(v):
                        tokens["access_token"] = v
                        return tokens

        return tokens

    @staticmethod
    def _extract_csrf(
        cookies: dict[str, str],
        local_storage: dict[str, Any],
        session_storage: dict[str, Any],
    ) -> str:
        for key in (
            "csrf_token",
            "csrfmiddlewaretoken",
            "_csrf",
            "X-CSRF-Token",
            "csrf-token",
            "csrftoken",
        ):
            for source in (cookies, local_storage, session_storage):
                val = source.get(key)
                if val and isinstance(val, str):
                    return val
        return ""

    @staticmethod
    def _extract_api_keys(headers: dict[str, str]) -> dict[str, str]:
        ignored = {
            "x-csrftoken", "x-csrf-token", "x-forwarded-for",
            "x-forwarded-proto", "x-request-id", "x-trace-id",
            "x-frame-options", "x-content-type-options",
            "x-xss-protection", "x-powered-by",
        }
        return {
            k: v for k, v in headers.items()
            if k.lower().startswith("x-") and k.lower() not in ignored
        }

    @staticmethod
    def _extract_domain(url: str) -> str:
        if not url:
            return ""
        if "://" in url:
            return (urlparse(url).hostname or "").lower()
        if "." in url:
            return url.lower()
        return ""

    @staticmethod
    async def validate_session(
        profile: SessionProfile,
        check_url: str | None = None,
    ) -> bool:
        url = check_url or f"https://{profile.domain}/"
        headers: dict[str, str] = {}
        if profile.cookies:
            headers["Cookie"] = "; ".join(
                f"{k}={v}" for k, v in profile.cookies.items()
            )
        for k, v in profile.headers.items():
            if k.lower() != "cookie":
                headers[k] = v
        if profile.tokens.get("access_token"):
            headers["Authorization"] = (
                f"Bearer {profile.tokens['access_token']}"
            )
        try:
            async with guarded_httpx_async_client(timeout=10, follow_redirects=True) as client:
                resp = await client.get(url, headers=headers)
                code = resp.status_code
                if code == 200:
                    logger.info("Session VALID: %s returned 200", url)
                    return True
                if code in (401, 403):
                    logger.warning("Session INVALID: %s returned %d", url, code)
                    return False
                ok = code < 400
                logger.info(
                    "Session check: %s returned %d -> %s", url, code, ok
                )
                return ok
        except Exception as exc:
            logger.warning("Session validation failed for %s: %s", url, exc)
            return False


def _snapshot_dir_for(profile_id: str) -> Path:
    """Return a single-name snapshot directory with 0700 permissions."""
    name = str(profile_id)
    if not name or name in {".", ".."} or any(c in name for c in ("/", "\\", "\x00")):
        raise ValueError("invalid snapshot profile id")
    target = SNAPSHOT_DIR / name
    target.mkdir(parents=True, exist_ok=True)
    os.chmod(target, 0o700)
    return target


def _write_snapshot_file(path: Path, text: str) -> None:
    """Write a 0600 regular file, refusing symlinks at the target path."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
    finally:
        if fd != -1:
            os.close(fd)


async def save_snapshot(profile: SessionProfile) -> Path:
    """Save a structured snapshot of the session to disk.

    Snapshots contain cookies and tokens, so the directory and every file are
    created/fixed to 0700/0600.  ``profile_id`` must be a single relative name.
    """
    snap_dir = _snapshot_dir_for(profile.profile_id)

    def _write(name: str, payload: Any) -> None:
        _write_snapshot_file(snap_dir / name, json.dumps(payload, indent=2))

    _write("cookies.json", profile.cookies)
    _write("localStorage.json", profile.local_storage)
    _write("sessionStorage.json", profile.session_storage)
    _write("headers.json", profile.headers)
    _write("tokens.json", profile.tokens)
    _write("metadata.json", {
        "profile_id": profile.profile_id,
        "domain": profile.domain,
        "created_at": profile.created_at,
        "last_validated": profile.last_validated,
        "is_valid": profile.is_valid,
        "role": profile.role,
        "api_keys": profile.api_keys,
        "csrf_token": profile.csrf_token,
        **profile.metadata,
    })

    logger.info("Session snapshot saved (%d files)", 6)
    return snap_dir


async def refresh_session(
    profile: SessionProfile,
    host: str = CDP_HOST,
    port: int = CDP_PORT,
) -> SessionProfile:
    """Re-extract cookies/tokens from CDP and update profile in place."""
    provider = CDPSessionProvider(host=host, port=port)
    fresh = await provider.extract(
        domain=profile.domain, profile_id=profile.profile_id
    )
    profile.cookies = fresh.cookies
    profile.headers = fresh.headers
    profile.tokens = fresh.tokens
    profile.api_keys = fresh.api_keys
    profile.csrf_token = fresh.csrf_token
    profile.local_storage = fresh.local_storage
    profile.session_storage = fresh.session_storage
    profile.is_valid = fresh.is_valid
    profile.last_validated = fresh.last_validated
    profile.metadata["refreshed_at"] = datetime.now(timezone.utc).isoformat()
    logger.info(
        "Session refreshed: %s (valid=%s)", profile.profile_id, profile.is_valid
    )
    return profile
