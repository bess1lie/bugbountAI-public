from __future__ import annotations

import logging
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.egress_guard import GuardedHTTPAdapter
from framework.governance.request_guard import OutOfScopeError, get_request_guard

logger = logging.getLogger(__name__)


# ── Unified Parameter Taxonomy ──────────────────────────────────
PARAM_CATEGORY_PATTERNS: dict[str, list[str]] = {
    "id":         ["id", "uuid", "guid", "user_id", "userId", "account_id", "accountId",
                   "order_id", "orderId", "wallet_id", "booking_id", "project_id", "projectId",
                   "organization_id", "organizationId", "org_id", "repo_id", "repository_id",
                   "session_id", "token_id", "payment_id", "invoice_id", "customer_id",
                   "object_id", "resource_id", "entity_id", "profile_id", "member_id"],
    "redirect":   ["redirect", "redirect_uri", "redirect_url", "redirect_to", "return",
                   "return_to", "return_url", "next", "continue", "callback", "callback_url",
                   "goto", "target", "dest", "destination", "origin", "referer", "referrer"],
    "url":        ["url", "uri", "link", "href", "src", "source", "endpoint", "api_url",
                   "webhook", "webhook_url", "notify_url", "proxy", "proxy_url", "image_url",
                   "avatar_url", "fetch", "load", "download", "upload"],
    "file":       ["file", "filename", "path", "filepath", "dir", "directory", "folder",
                   "root", "template", "include", "inc", "load", "view", "doc", "document",
                   "content", "page", "show", "display"],
    "command":    ["cmd", "command", "exec", "execute", "run", "shell", "bash", "sh",
                   "ping", "traceroute", "nslookup", "dig", "host"],
    "email":      ["email", "mail", "email_address", "from", "to", "cc", "bcc", "sender",
                   "recipient", "contact"],
    "token":      ["token", "access_token", "refresh_token", "api_key", "apikey",
                   "secret", "password", "passwd", "auth", "authorization", "bearer",
                   "jwt", "csrf", "csrf_token", "nonce", "signature", "hash"],
    "amount":     ["amount", "price", "cost", "total", "sum", "balance", "value",
                   "quantity", "qty", "count", "limit", "offset", "discount", "coupon"],
    "role":       ["role", "permission", "access", "level", "type", "status", "scope",
                   "group", "team", "admin", "owner", "moderator"],
    "query":      ["q", "query", "search", "filter", "sort", "order", "page", "keyword",
                   "term", "text", "name", "title", "description", "message", "body",
                   "comment", "note"],
}

PARAM_TO_ADAPTERS: dict[str, list[str]] = {
    "id":         ["sqli_detection", "xss_detection"],
    "redirect":   ["open_redirect_detection", "ssrf_detection"],
    "url":        ["ssrf_detection", "open_redirect_detection", "oob"],
    "file":       ["lfi_detection", "cmdi"],
    "command":    ["cmdi", "oob"],
    "email":      ["xss_detection", "sqli_detection"],
    "token":      ["sqli_detection", "ssrf_detection"],
    "amount":     ["sqli_detection", "xss_detection"],
    "role":       ["sqli_detection", "xss_detection"],
    "query":      ["sqli_detection", "xss_detection", "ssti_detection"],
    "default":    ["sqli_detection", "xss_detection", "open_redirect_detection",
                   "ssrf_detection", "lfi_detection", "ssti_detection", "cmdi", "oob"],
}

CAPABILITY_TO_VULN_NAME: dict[str, str] = {
    "sqli_detection": "SQL Injection",
    "xss_detection": "XSS",
    "open_redirect_detection": "Open Redirect",
    "ssrf_detection": "SSRF",
    "lfi_detection": "LFI",
    "ssti_detection": "SSTI",
    "cmdi": "Command Injection",
    "command_injection_detection": "Command Injection",
    "oob": "OOB",
}


def classify_param(name: str, param_type: str = "string") -> str:
    name_lower = name.lower().strip()
    for category, patterns in PARAM_CATEGORY_PATTERNS.items():
        if name_lower in patterns:
            return category
    for category, patterns in PARAM_CATEGORY_PATTERNS.items():
        for p in patterns:
            if p in name_lower or name_lower in p:
                return category
    if param_type in ("uuid", "int") and ("id" in name_lower or "key" in name_lower):
        return "id"
    return "query"


def adapters_for_params(params: list[dict[str, Any]]) -> set[str]:
    if not params:
        return set(PARAM_TO_ADAPTERS["default"])
    categories: set[str] = set()
    for p in params:
        name = p.get("name", "")
        ptype = p.get("param_type", p.get("type", "string"))
        categories.add(classify_param(name, ptype))
    adapters: set[str] = set()
    for cat in categories:
        adapters.update(PARAM_TO_ADAPTERS.get(cat, PARAM_TO_ADAPTERS["default"]))
    return adapters if adapters else set(PARAM_TO_ADAPTERS["default"])


@dataclass
class VulnTestResult:
    vulnerable: bool
    vulnerability_type: str
    payload: str
    parameter: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    severity: str = "info"
    request: str = ""
    response: str = ""
    status_code: int = 0
    curl_command: str = ""
    raw_request: str = ""
    raw_response: str = ""
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "vulnerable": self.vulnerable,
            "vulnerability_type": self.vulnerability_type,
            "payload": self.payload,
            "parameter": self.parameter,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "severity": self.severity,
            "request": self.request,
            "response": self.response,
            "status_code": self.status_code,
            "curl_command": self.curl_command,
            "raw_request": self.raw_request,
            "raw_response": self.raw_response,
            "duration_seconds": self.duration_seconds,
        }


@dataclass
class InjectionPoint:
    url: str
    method: str = "GET"
    params: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    body_params: dict[str, str] = field(default_factory=dict)


class VulnTestAdapter(Adapter):
    capability_id = "vuln_test_base"
    tool_name = "vuln_test"
    description = "Base HTTP vulnerability testing adapter"

    def __init__(self, artifacts_dir: str | Path = "workspace/artifacts"):
        super().__init__(artifacts_dir)
        self._timeout: int = 15
        self.calibration_enabled: bool = True
        self._session_headers: dict[str, str] = {}
        self._original_request: dict[str, Any] = {}
        self._real_params: list[dict[str, Any]] = []


    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        return ["echo", "vuln_test", target]

    def _get_active_params(self, fallback_params: list[str] | None = None) -> list[str]:
        """Return real extracted params if available, otherwise fallback."""
        if self._real_params:
            return [p["name"] for p in self._real_params[:10]]
        return fallback_params or []

    def _get_params_dict(self, target: str, fallback_param: str = "id",
                         fallback_value: str | None = None) -> dict[str, str]:
        """Return params as {name: value} dict, preferring real extracted params."""
        if self._real_params:
            logger.info("[DEBUG] Using real_params: true | count=%d", len(self._real_params))
            return {p["name"]: p.get("value", p["name"]) for p in self._real_params[:10]}
        
        logger.info("[DEBUG] Using fallback: true | reason=no real_params found")
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(target)
        qs = parse_qs(parsed.query) if parsed.query else {}
        if qs:
            return {k: v[0] if v else "" for k, v in qs.items()}
        return {fallback_param: fallback_value if fallback_value is not None else fallback_param}

    def _extract_params(self, target: str, fallback: dict[str, str] | None = None,
                         param_filter: list[str] | None = None) -> dict[str, str]:
        """Extract parameters — uses real_params from ParameterExtractor, falls back to URL parsing.
        
        Subclasses that override this should call super()._extract_params() for the priority logic.
        param_filter: if provided, only return params whose names are in this list.
        """
        fallback_name = next(iter(fallback), "id") if fallback else "id"
        params = self._get_params_dict(
            target, fallback_name, (fallback or {}).get(fallback_name)
        )
        
        if not params and fallback:
            params = fallback
        if param_filter:
            filtered = {k: v for k, v in params.items() if any(p.lower() == k.lower() for p in param_filter)}
            if filtered:
                return filtered
        return params

    @staticmethod
    def _build_curl_command(
        url: str,
        method: str = "GET",
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        parts = ["curl", "-s", "-L"]
        if method != "GET":
            parts.extend(["-X", method])
        if headers:
            for k in sorted(headers):
                v = headers[k]
                escaped_val = v.replace("'", "'\\''")
                parts.extend(["-H", f"'{k}: {escaped_val}'"])
        if data:
            encoded = urllib.parse.urlencode(data)
            parts.extend(["-d", f"'{encoded}'"])
        escaped_url = url.replace("'", "'\\''")
        parts.append(f"'{escaped_url}'")
        return " ".join(parts)

    def _build_poc_result(
        self,
        vuln_type: str,
        payload: str,
        parameter: str,
        evidence: list[dict[str, Any]],
        confidence: float,
        severity: str,
        url: str,
        method: str,
        req_headers: dict[str, str] | None,
        req_data: dict[str, str] | None,
        status: int,
        resp_body: str,
        resp_headers: dict[str, str],
        duration: float,
    ) -> VulnTestResult:
        curl = self._build_curl_command(url, method, req_data, req_headers)
        raw_req = self._build_request_text(method, url, req_headers)
        raw_resp = self._build_response_text(status, resp_headers, resp_body)
        return VulnTestResult(
            vulnerable=True,
            vulnerability_type=vuln_type,
            payload=payload,
            parameter=parameter,
            evidence=evidence,
            confidence=confidence,
            severity=severity,
            request=f"{method} {url}",
            response=resp_body[:2000],
            status_code=status,
            curl_command=curl,
            raw_request=raw_req,
            raw_response=raw_resp,
            duration_seconds=duration,
        )

    def _make_request(
        self,
        url: str,
        method: str = "GET",
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 15,
        auth_headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        # High Fidelity baseline
        req_headers = dict(self._original_request.get("headers", {}))
        req_headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
            "Accept": "*/*",
        })
        
        if headers:
            req_headers.update(headers)
        if auth_headers:
            req_headers.update(auth_headers)
        if self._session_headers:
            req_headers.update(self._session_headers)
            
        # Use original method if available, otherwise use the passed one
        final_method = self._original_request.get("method", method)
        
        # For high fidelity, if we have a payload in 'data', we only want to change that param in the original request.
        # If the adapter already passed a modified URL in 'url', we use that.
        # If the adapter passed 'data', we should merge it with the original body.
        final_data = data
        if self._original_request.get("body") and not data:
            final_data = self._original_request["body"]
        elif self._original_request.get("body") and data:
            # merge data into original body if original body is JSON
            try:
                import json
                orig_body = json.loads(self._original_request["body"])
                if isinstance(orig_body, dict):
                    orig_body.update(data)
                    final_data = json.dumps(orig_body)
            except Exception:
                final_data = data # fallback to just the payload

        # TLS verification stays enabled.  The guarded adapter pins the vetted
        # IP at connect time but still validates the certificate/SNI for the
        # original hostname; IP pinning is not a substitute for TLS validation.
        guard = get_request_guard()
        # Fail closed before the first hop; the response hook re-checks every
        # Location before requests sends the next (redirect) request.
        guard.check_url(url, final_method)
        session = requests.Session()
        # Env proxies could resolve/forward the target outside the pinned path.
        session.trust_env = False
        session.mount("http://", GuardedHTTPAdapter.create())
        session.mount("https://", GuardedHTTPAdapter.create())
        session.hooks["response"].append(guard.check_requests_response)
        try:
            resp = session.request(
                method=final_method,
                url=url,
                data=final_data,
                headers=req_headers,
                timeout=timeout,
                allow_redirects=True,
                verify=True,
            )
            body = resp.text
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status_code, body, resp_headers
        except OutOfScopeError:
            raise
        except requests.exceptions.Timeout:
            return 0, "", {}
        except requests.exceptions.ConnectionError:
            return 0, "", {}
        except Exception:
            return 0, "", {}
        finally:
            session.close()

    def _build_request_text(self, method: str, url: str, headers: dict[str, str] | None, body: str = "") -> str:
        lines = [f"{method} {url} HTTP/1.1"]
        if headers:
            for k, v in headers.items():
                lines.append(f"{k}: {v}")
        if body:
            lines.append("")
            lines.append(body)
        return "\n".join(lines)

    def _build_response_text(self, status: int, headers: dict[str, str] | None, body: str) -> str:
        lines = [f"HTTP/1.1 {status}"]
        if headers:
            for k, v in headers.items():
                lines.append(f"{k}: {v}")
        lines.append("")
        lines.append(body[:2000])
        return "\n".join(lines)

    def test_endpoint(
        self,
        injection_point: InjectionPoint,
        timeout: int = 15,
    ) -> tuple[int, str, dict[str, str]]:
        if injection_point.method == "GET" and injection_point.params:
            parsed = urllib.parse.urlparse(injection_point.url)
            query_parts = []
            if parsed.query:
                query_parts.append(parsed.query)
            query_parts.append(urllib.parse.urlencode(injection_point.params))
            full_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{'&'.join(query_parts)}"
            return self._make_request(full_url, "GET", timeout=timeout)
        elif injection_point.method == "POST" and injection_point.body_params:
            return self._make_request(
                injection_point.url, "POST",
                data=injection_point.body_params,
                headers=injection_point.headers,
                timeout=timeout,
            )
        return self._make_request(
            injection_point.url, injection_point.method,
            headers=injection_point.headers,
            timeout=timeout,
        )

    def validate_target(self, target: str) -> bool:
        return target.startswith(("http://", "https://"))


    def _calibrate_confidences(self, results: list[VulnTestResult]) -> list[VulnTestResult]:
        if not self.calibration_enabled or len(results) < 2:
            return results

        param_groups: dict[str, list[VulnTestResult]] = {}
        for r in results:
            param_groups.setdefault(r.parameter, []).append(r)

        for param, group in param_groups.items():
            unique_types = {r.vulnerability_type for r in group}
            tech_count = len(unique_types)

            for r in group:
                if tech_count >= 2:
                    r.confidence = min(r.confidence + 0.1, 0.99)
                    r.evidence.append({
                        "type": "confidence_calibration",
                        "boost": "multi_technique",
                        "techniques_confirmed": list(unique_types),
                    })
                if tech_count == 1 and len(group) > 1:
                    r.confidence = min(r.confidence + 0.05, 0.95)
                    r.evidence.append({
                        "type": "confidence_calibration",
                        "boost": "multi_payload",
                        "payload_count": len(group),
                    })

        return results

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        if not self.validate_target(target):
            return AdapterResult(success=False, error=f"Invalid target: {target}")
        
        self._session_headers = kwargs.pop("auth_headers", {}) or {}
        self._real_params = kwargs.pop("real_params", []) or []
        
        # High Fidelity Replay Context
        self._original_request = {
            "headers": kwargs.pop("original_headers", {}),
            "body": kwargs.pop("original_body", None),
            "cookies": kwargs.pop("original_cookies", ""),
            "method": kwargs.pop("original_method", "GET"),
        }
        
        # DEBUG TRACE: Required by Engineering Mode
        logger.info("[DEBUG TRACE] Adapter: %s | Target: %s", self.tool_name, target)
        if self._real_params:
            logger.info("[DEBUG TRACE] real_params: %s", [p["name"] for p in self._real_params])
        else:
            logger.info("[DEBUG TRACE] real_params: None (will use fallback)")
        
        start = time.monotonic()
        try:
            # First, run passive tests if implemented
            passive_results = []
            if hasattr(self, "_run_passive_tests"):
                passive_results = self._run_passive_tests(target, kwargs.get("artifacts", []), timeout)
            
            # Then, run active tests
            active_results = self._run_tests(target, timeout=timeout, **kwargs)
            
            all_results = passive_results + active_results
            all_results = self._calibrate_confidences(all_results)
            
            elapsed = time.monotonic() - start
            return AdapterResult(
                success=True,
                data=[r.to_dict() for r in all_results if r.vulnerable],
                duration_seconds=elapsed,
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            return AdapterResult(success=False, error=str(e), duration_seconds=elapsed)

    def _run_tests(self, target: str, timeout: int = 120, **kwargs: Any) -> list[VulnTestResult]:
        raise NotImplementedError
    
    def _run_passive_tests(self, target: str, artifacts: list[dict[str, Any]], timeout: int = 120) -> list[VulnTestResult]:
        return []
