from __future__ import annotations

import json
import logging
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from framework.auth.models import SessionProfile
from framework.auth.vault import SessionVault
from framework.auth.diff_engine import DiffEngine, DiffResult
from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import OutOfScopeError, guarded_httpx_client

logger = logging.getLogger(__name__)


@dataclass
class HTTPRequest:
    request_id: str
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    params: dict[str, str] = field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    graphql_query: str = ""
    graphql_variables: dict[str, Any] = field(default_factory=dict)
    files: list[dict[str, str]] = field(default_factory=list)
    profile_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    response_status: int = 0
    response_body: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        r = {
            "request_id": self.request_id, "method": self.method, "url": self.url,
            "headers": dict(self.headers), "body": self.body,
            "params": dict(self.params), "json_body": self.json_body,
            "graphql_query": self.graphql_query, "graphql_variables": self.graphql_variables,
            "files": self.files, "profile_id": self.profile_id, "timestamp": self.timestamp,
            "response_status": self.response_status, "response_body": self.response_body[:2000],
            "response_headers": dict(self.response_headers),
        }
        return r

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> HTTPRequest:
        return cls(
            request_id=d.get("request_id", ""), method=d.get("method", "GET"),
            url=d.get("url", ""), headers=d.get("headers", {}),
            body=d.get("body"), params=d.get("params", {}),
            json_body=d.get("json_body"), graphql_query=d.get("graphql_query", ""),
            graphql_variables=d.get("graphql_variables", {}),
            files=d.get("files", []), profile_id=d.get("profile_id", ""),
            timestamp=d.get("timestamp", ""), response_status=d.get("response_status", 0),
            response_body=d.get("response_body", ""), response_headers=d.get("response_headers", {}),
        )


@dataclass
class ReplayResult:
    original_request: HTTPRequest
    replayed_request: HTTPRequest
    diff: DiffResult
    success: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "original": self.original_request.to_dict(),
            "replayed": self.replayed_request.to_dict(),
            "diff": self.diff.to_dict(),
            "success": self.success,
            "error": self.error,
        }


class ReplayEngine:
    def __init__(self, vault: SessionVault | None = None, state_manager: Any = None, max_requests: int = 5000):
        self._history: list[HTTPRequest] = []
        self.vault = vault or SessionVault()
        self.diff_engine = DiffEngine()
        self._sm = state_manager
        self._max_requests = max_requests
        if self._sm:
            self._load()

    def _persist(self) -> None:
        if not self._sm:
            return
        try:
            from framework.state_manager.models import Role
            data = {"requests": [r.to_dict() for r in self._history[-self._max_requests:]]}
            self._sm.write("request_vault.json", data, Role.RECOVERY, reason="RequestVault persist", skip_invariants=True)
        except Exception:
            pass

    def _load(self) -> None:
        if not self._sm:
            return
        try:
            data = self._sm.read("request_vault.json")
            for rd in (data or {}).get("requests", []):
                self._history.append(HTTPRequest.from_dict(rd))
        except Exception:
            pass

    def _evict_if_needed(self) -> None:
        while len(self._history) > self._max_requests:
            self._history.pop(0)

    def record_request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        profile_id: str = "",
    ) -> HTTPRequest:
        req = HTTPRequest(
            request_id=f"req_{len(self._history):06d}",
            method=method, url=url,
            headers=headers or {},
            body=body,
            profile_id=profile_id,
        )
        status, resp_body, resp_headers = self._send(req, profile_id)
        req.response_status = status
        req.response_body = resp_body
        req.response_headers = resp_headers
        self._history.append(req)
        self._evict_if_needed()
        self._persist()
        return req

    def replay_with_profile(
        self,
        original_request: HTTPRequest,
        target_profile_id: str,
        param_overrides: dict[str, str] | None = None,
    ) -> ReplayResult:
        replayed = HTTPRequest(
            request_id=f"replay_{len(self._history):06d}",
            method=original_request.method,
            url=self._apply_param_overrides(original_request.url, param_overrides or {}),
            headers=dict(original_request.headers),
            body=original_request.body,
            params=dict(original_request.params),
            json_body=original_request.json_body,
            profile_id=target_profile_id,
        )
        if param_overrides and original_request.json_body:
            replayed.json_body = {**original_request.json_body, **param_overrides}
        elif param_overrides and original_request.body:
            replayed.body = self._apply_body_overrides(original_request.body, param_overrides)

        status, resp_body, resp_headers = self._send(replayed, target_profile_id)
        replayed.response_status = status
        replayed.response_body = resp_body
        replayed.response_headers = resp_headers

        diff = self.diff_engine.compare(
            original_request.response_body, replayed.response_body,
            original_request.response_status, replayed.response_status,
        )
        self._history.append(replayed)
        self._evict_if_needed()
        self._persist()

        return ReplayResult(
            original_request=original_request,
            replayed_request=replayed,
            diff=diff,
            success=diff.verdict != "AUTH_REQUIRED",
        )

    def get_idor_candidates(self) -> list[tuple[str, HTTPRequest]]:
        candidates: list[tuple[str, HTTPRequest]] = []
        for req in self._history:
            parsed = urllib.parse.urlparse(req.url)
            params = urllib.parse.parse_qs(parsed.query)
            for name in params:
                from framework.auth.parameter_extractor import ID_PARAM_PATTERNS
                for pattern in ID_PARAM_PATTERNS:
                    if pattern.search(name):
                        candidates.append((name, req))
                        break
        return candidates

    def _send(
        self, request: HTTPRequest, profile_id: str = "",
    ) -> tuple[int, str, dict[str, str]]:
        hdrs = dict(request.headers)
        if profile_id:
            profile: SessionProfile | None = self.vault.get(profile_id) if self.vault else None
            if profile and profile.is_valid:
                if profile.cookies:
                    cookie_str = "; ".join(f"{k}={v}" for k, v in profile.cookies.items())
                    hdrs["Cookie"] = cookie_str
                if profile.tokens.get("access_token"):
                    hdrs["Authorization"] = f"Bearer {profile.tokens['access_token']}"
                for k, v in profile.headers.items():
                    hdrs[k] = v

        data_bytes: bytes | None = None
        if request.body:
            data_bytes = request.body.encode("utf-8")
        elif request.json_body:
            data_bytes = json.dumps(request.json_body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"

        try:
            # Every hop (including redirects) is checked by the guarded client.
            # A recorded request pointing outside the campaign scope is refused
            # before any socket is opened — replay must not become an egress
            # bypass for URLs captured in a browser session.
            with guarded_httpx_client(timeout=15, follow_redirects=True) as client:
                resp = client.request(request.method, request.url, headers=hdrs, content=data_bytes)
            body = resp.text
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status_code, body, resp_headers
        except (OutOfScopeError, EgressBlocked):
            logger.warning("Replay: refusing out-of-scope request %s", request.method)
            return 0, "", {}
        except Exception:
            return 0, "", {}

    @staticmethod
    def _apply_param_overrides(url: str, overrides: dict[str, str]) -> str:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        for k, v in overrides.items():
            qs[k] = [v]
        new_query = urllib.parse.urlencode(qs, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))

    @staticmethod
    def _apply_body_overrides(body: str, overrides: dict[str, str]) -> str:
        qs = urllib.parse.parse_qs(body, keep_blank_values=True)
        for k, v in overrides.items():
            qs[k] = [v]
        return urllib.parse.urlencode(qs, doseq=True)
