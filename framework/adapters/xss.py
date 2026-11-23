from __future__ import annotations

import logging
import re
import urllib.parse
from typing import Any

from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult

logger = logging.getLogger(__name__)

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "\"><script>alert(1)</script>",
    "'><script>alert(1)</script>",
    "';alert(1);//",
    "\"><img src=x onerror=alert(1)>",
    "<ScRiPt>alert(1)</sCrIpT>",
    "<IMG SRC=x onerror=alert(1)>",
    "<body onload=alert(1)>",
    "<input autofocus onfocus=alert(1)>",
]

XSS_MARKERS = [
    re.compile(r"<script>alert\(1\)</script>", re.I),
    re.compile(r"<img[^>]*src=x[^>]*onerror=alert\(1\)", re.I),
    re.compile(r"<svg[^>]*onload=alert\(1\)", re.I),
    re.compile(r"<body[^>]*onload=alert\(1\)", re.I),
    re.compile(r"<input[^>]*autofocus[^>]*onfocus=alert\(1\)", re.I),
    re.compile(r"<ScRiPt>alert\(1\)</sCrIpT>", re.I),
]


class XSSAdapter(VulnTestAdapter):
    capability_id = "xss_detection"
    tool_name = "xss"
    description = "Cross-Site Scripting (XSS) detection via reflected payload testing"

    def _run_tests(self, target: str, timeout: int = 120, **kwargs: Any) -> list[VulnTestResult]:
        results: list[VulnTestResult] = []
        params = self._get_params_dict(target)
        if not params:
            return results

        for param_name, param_value in params.items():
            logger.info("XSS: testing parameter %s on %s", param_name, target)
            result = self._test_reflected(target, param_name)
            if result:
                results.append(result)

        return results

    def _run_passive_tests(self, target: str, artifacts: list[dict[str, Any]], timeout: int = 120) -> list[VulnTestResult]:
        results: list[VulnTestResult] = []
        for artifact in artifacts:
            body = artifact.get("response", "")
            if not body:
                continue
            
            for marker in XSS_MARKERS:
                if marker.search(body):
                    results.append(VulnTestResult(
                        vulnerable=True,
                        vulnerability_type="Cross-Site Scripting (Reflected)",
                        payload="N/A (Passive)",
                        parameter="unknown",
                        evidence=[{
                            "type": "reflected_xss_passive",
                            "marker": marker.pattern,
                            "body_snippet": body[:500],
                        }],
                        confidence=0.5,
                        severity="medium",
                        request="Passive Analysis",
                        response=body[:2000],
                        status_code=artifact.get("status_code", 200),
                    ))
                    break
        return results

    def _extract_params(self, target: str) -> dict[str, str]:

        params: dict[str, str] = {}
        parsed = urllib.parse.urlparse(target)
        if parsed.query:
            for pair in parsed.query.split("&"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    params[urllib.parse.unquote(k)] = urllib.parse.unquote(v)
        if not params:
            params["q"] = "test"
            params["s"] = "test"
        return params

    def _build_test_url(self, base_url: str, param_name: str, payload: str) -> str:
        parsed = urllib.parse.urlparse(base_url)
        current = dict(urllib.parse.parse_qsl(parsed.query))
        if not current:
            current = {param_name: "1"}
        current[param_name] = payload
        new_query = urllib.parse.urlencode(current)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"

    def _test_reflected(self, target: str, param_name: str) -> VulnTestResult | None:
        baseline_url = self._build_test_url(target, param_name, "xss_test_baseline")
        baseline_status, baseline_body, _ = self._make_request(baseline_url, timeout=self._timeout)
        if baseline_status == 0:
            return None

        for payload in XSS_PAYLOADS:
            test_url = self._build_test_url(target, param_name, payload)
            status, body, _ = self._make_request(test_url, timeout=self._timeout)
            if status == 0:
                continue

            for marker in XSS_MARKERS:
                if marker.search(body):
                    evidence_snippet = _extract_context(body, marker.pattern, 200)
                    return VulnTestResult(
                        vulnerable=True,
                        vulnerability_type="Cross-Site Scripting (Reflected)",
                        payload=payload,
                        parameter=param_name,
                        evidence=[{
                            "type": "reflected_xss",
                            "marker": marker.pattern,
                            "body_snippet": evidence_snippet,
                            "baseline_length": len(baseline_body),
                            "test_length": len(body),
                        }],
                        confidence=0.9,
                        severity="high",
                        request=f"GET {test_url}",
                        response=body[:2000],
                        status_code=status,
                    )

            if payload in body:
                evidence_snippet = _extract_context(body, re.escape(payload), 200)
                return VulnTestResult(
                    vulnerable=True,
                    vulnerability_type="Cross-Site Scripting (Reflected)",
                    payload=payload,
                    parameter=param_name,
                    evidence=[{
                        "type": "reflected_xss",
                        "reflected_payload": payload,
                        "body_snippet": evidence_snippet,
                    }],
                    confidence=0.85,
                    severity="high",
                    request=f"GET {test_url}",
                    response=body[:2000],
                    status_code=status,
                )

        return None


def _extract_context(text: str, pattern: str, window: int = 100) -> str:
    match = re.search(pattern, text, re.I)
    if not match:
        return text[:window]
    start = max(0, match.start() - window)
    end = min(len(text), match.end() + window)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return f"{prefix}{text[start:end]}{suffix}"
