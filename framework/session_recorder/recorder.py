from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from framework.auth.providers.cdp import (
    CDP_DISABLED_REASON,
    assert_cdp_endpoint_allowed,
)
from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import (
    OutOfScopeError,
    guarded_httpx_client,
)
from framework.paths import ensure_parent, get_sessions_dir

logger = logging.getLogger(__name__)


@dataclass
class RecordedRequest:
    url: str
    method: str
    headers: dict[str, str]
    body: str | None
    timestamp: str
    request_id: str

    graphql_query: str | None = None
    graphql_variables: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "headers": self.headers,
            "body": self.body,
            "timestamp": self.timestamp,
            "request_id": self.request_id,
            "graphql_query": self.graphql_query,
            "graphql_variables": self.graphql_variables,
        }


@dataclass
class RecordedResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: str | None
    timestamp: str
    request_id: str

    extracted_object_ids: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "headers": self.headers,
            "body": self.body,
            "timestamp": self.timestamp,
            "request_id": self.request_id,
            "extracted_object_ids": self.extracted_object_ids,
        }


@dataclass
class RecordedExchange:
    request: RecordedRequest
    response: RecordedResponse | None
    domain: str
    path: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "path": self.path,
            "request": self.request.to_dict(),
            "response": self.response.to_dict() if self.response else None,
        }


SESSION_RECORDINGS_DIR = get_sessions_dir()


class SessionRecorder:
    def __init__(self, host: str = "127.0.0.1", port: int = 9222):
        self._host = host
        self._port = port
        self._recordings: list[RecordedExchange] = []
        self._pending: dict[str, RecordedRequest] = {}
        self._running = False
        self._profile_id: str = ""
        self._domain: str = ""
        self._msg_id = 0
        self._ws: Any = None

    @property
    def recordings(self) -> list[RecordedExchange]:
        return list(self._recordings)

    async def start(self, profile_id: str = "default", domain: str = "") -> None:
        import websockets

        self._profile_id = profile_id
        self._domain = domain

        # Find active page.  CDP's local debug endpoint is outside the
        # governance scope, so recording fails closed in the public profile.
        pages_url = f"http://{self._host}:{self._port}/json"
        try:
            assert_cdp_endpoint_allowed(pages_url)
            with guarded_httpx_client(timeout=5) as client:
                resp = client.get(pages_url)
                resp.raise_for_status()
                pages = resp.json()
        except (OutOfScopeError, EgressBlocked) as exc:
            raise ConnectionError(f"{CDP_DISABLED_REASON}: {exc}") from exc

        target = None
        for p in pages:
            if p.get("type") == "page":
                pd = self._extract_domain(p.get("url", ""))
                if not domain or (pd and domain in pd):
                    target = p
                    break

        if not target:
            raise ConnectionError("No page targets found via CDP")

        ws_url = target["webSocketDebuggerUrl"]
        try:
            assert_cdp_endpoint_allowed(ws_url)
        except (OutOfScopeError, EgressBlocked) as exc:
            raise ConnectionError(f"{CDP_DISABLED_REASON}: {exc}") from exc
        self._ws = await websockets.connect(ws_url, max_size=2 ** 20)

        # Enable Network tracking
        await self._cdp_call("Network.enable")

        # Listen for events in background
        self._running = True

        logger.info(
            "SessionRecorder started for profile '%s' on %s",
            profile_id, domain or "auto",
        )

    async def _cdp_call(
        self, method: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        self._msg_id += 1
        msg = {"id": self._msg_id, "method": method}
        if params:
            msg["params"] = params
        await self._ws.send(json.dumps(msg))
        while True:
            raw = await self._ws.recv()
            data = json.loads(raw)
            if "id" in data and data["id"] == self._msg_id:
                return data.get("result", {})

    async def listen(self, timeout: float | None = None) -> int:
        import asyncio
        import websockets

        start = asyncio.get_event_loop().time()
        captured = 0

        while self._running:
            try:
                raw = await asyncio.wait_for(
                    self._ws.recv(), timeout=1.0
                )
                data = json.loads(raw)
                method = data.get("method", "")

                if method == "Network.requestWillBeSent":
                    self._handle_request(data.get("params", {}))
                elif method == "Network.responseReceived":
                    self._handle_response(data.get("params", {}))
                elif method == "Network.loadingFinished":
                    self._finalize_exchange(data.get("params", {}))

                captured += 1

            except asyncio.TimeoutError:
                pass
            except websockets.ConnectionClosed:
                logger.info("SessionRecorder: CDP connection closed")
                break

            if timeout and (asyncio.get_event_loop().time() - start) > timeout:
                break

        return captured

    def stop(self) -> list[RecordedExchange]:
        self._running = False
        logger.info(
            "SessionRecorder stopped: %d exchanges captured",
            len(self._recordings),
        )
        return self._recordings

    def _handle_request(self, params: dict[str, Any]) -> None:
        req = params.get("request", {})
        req_id = params.get("requestId", "")
        url = req.get("url", "")
        method = req.get("method", "GET")
        headers = req.get("headers", {})
        post_data = req.get("postData")

        # Only record target domain
        if self._domain and self._domain not in url:
            return

        # Parse GraphQL from request body
        gql_query = None
        gql_vars = None
        if post_data:
            try:
                body = json.loads(post_data) if isinstance(post_data, str) else {}
                if "query" in body and isinstance(body["query"], str):
                    gql_query = body["query"]
                    gql_vars = body.get("variables", {})
            except (json.JSONDecodeError, TypeError):
                pass

        recorded_req = RecordedRequest(
            url=url,
            method=method,
            headers=dict(headers),
            body=post_data,
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id=req_id,
            graphql_query=gql_query,
            graphql_variables=gql_vars,
        )
        self._pending[req_id] = recorded_req

    def _handle_response(self, params: dict[str, Any]) -> None:
        resp = params.get("response", {})
        req_id = params.get("requestId", "")
        url = resp.get("url", "")

        if self._domain and self._domain not in url:
            return

        base_req = self._pending.get(req_id)
        if not base_req:
            return

        headers = resp.get("headers", {})
        status = resp.get("status", 0)

        recorded_resp = RecordedResponse(
            url=url,
            status=status,
            headers=dict(headers),
            body=None,
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id=req_id,
        )
        # Don't finalize yet — wait for body via loadingFinished
        # Store response metadata with the request
        self._pending[req_id].headers = dict(headers)
        if hasattr(base_req, "_response_meta"):
            base_req._response_meta = recorded_resp
        else:
            base_req._response_meta = recorded_resp  # type: ignore[attr-defined]

    def _finalize_exchange(self, params: dict[str, Any]) -> None:
        req_id = params.get("requestId", "")
        base_req = self._pending.pop(req_id, None)
        if not base_req:
            return

        resp_meta = getattr(base_req, "_response_meta", None)
        parsed_url = urlparse(base_req.url)
        domain = parsed_url.hostname or ""
        path = parsed_url.path or ""

        body = None
        if resp_meta and "content-type" in {
            k.lower(): v for k, v in resp_meta.headers.items()
        }.get("content-type", ""):
            # Try to get response body via CDP
            try:
                import asyncio
                result = asyncio.get_event_loop().run_until_complete(
                    self._cdp_call("Network.getResponseBody", {"requestId": req_id})
                )
                body = result.get("body")
            except Exception:
                pass

        if resp_meta:
            resp_meta.body = body
            resp_meta.extracted_object_ids = self._extract_object_ids(body or "")

        exchange = RecordedExchange(
            request=base_req,
            response=resp_meta,
            domain=domain,
            path=path,
        )
        self._recordings.append(exchange)

    @staticmethod
    def _extract_object_ids(body: str) -> list[dict[str, Any]]:
        if not body:
            return []
        ids: list[dict[str, Any]] = []
        patterns = {
            "order_id": re.compile(r'"order_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "booking_id": re.compile(r'"booking_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "transaction_id": re.compile(r'"transaction_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "payment_id": re.compile(r'"payment_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "user_id": re.compile(r'"user_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "hotel_id": re.compile(r'"hotel_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "room_id": re.compile(r'"room_id"\s*:\s*"([^"]+)"', re.IGNORECASE),
            "id": re.compile(r'"id"\s*:\s*"([0-9a-fA-F-]{36})"'),  # UUIDs only
        }
        for name, pat in patterns.items():
            for m in pat.finditer(body):
                ids.append({"name": name, "value": m.group(1), "source": "response_body"})
        return ids

    @staticmethod
    def _extract_domain(url: str) -> str:
        if not url:
            return ""
        if "://" in url:
            return (urlparse(url).hostname or "").lower()
        if "." in url:
            return url.lower()
        return ""

    async def save(self, path: str | Path | None = None) -> Path:
        recordings_dir = get_sessions_dir()
        recordings_dir.mkdir(parents=True, exist_ok=True)

        save_path = Path(path) if path else recordings_dir / f"{self._profile_id}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}.json"
        ensure_parent(save_path)

        data = {
            "profile_id": self._profile_id,
            "domain": self._domain,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "total_exchanges": len(self._recordings),
            "exchanges": [exc.to_dict() for exc in self._recordings],
            "extracted_object_ids": self._get_all_object_ids(),
            "graphql_queries": self._get_graphql_queries(),
        }

        save_path.write_text(json.dumps(data, indent=2, default=str))
        logger.info("Session recording saved: %s (%d exchanges)", save_path, len(self._recordings))
        return save_path

    def _get_all_object_ids(self) -> list[dict[str, Any]]:
        all_ids: list[dict[str, Any]] = []
        seen: set[str] = set()
        for exc in self._recordings:
            if exc.response:
                for oid in exc.response.extracted_object_ids:
                    sig = f"{oid['name']}:{oid['value']}"
                    if sig not in seen:
                        seen.add(sig)
                        all_ids.append(oid)
        return all_ids

    def _get_graphql_queries(self) -> list[dict[str, Any]]:
        queries: list[dict[str, Any]] = []
        seen: set[str] = set()
        for exc in self._recordings:
            if exc.request.graphql_query:
                sig = exc.request.graphql_query[:100]
                if sig not in seen:
                    seen.add(sig)
                    queries.append({
                        "query": exc.request.graphql_query,
                        "variables": exc.request.graphql_variables,
                        "url": exc.request.url,
                    })
        return queries
