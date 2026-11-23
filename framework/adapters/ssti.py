from __future__ import annotations

import logging
import re
import urllib.parse
from typing import Any

from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult

logger = logging.getLogger(__name__)

SSTI_PAYLOADS = [
    ("{{7*7}}", re.compile(r"49\b")),
    ("{{7*'7'}}", re.compile(r"7777777")),
    ("<%= 7*7 %>", re.compile(r"49")),
    ("${7*7}", re.compile(r"49")),
    ("${{7*7}}", re.compile(r"49")),
    ("#{7*7}", re.compile(r"49")),
    ("*{7*7}", re.compile(r"49")),
]

SSTI_ENGINE_PAYLOADS: list[tuple[str, str, re.Pattern[str]]] = [
    ("{{config}}", "flask_config", re.compile(r"<Config\s*\{|ENV|SECRET_KEY|DEBUG", re.I)),
    ("${env}", "spring_env", re.compile(r"PATH|HOME|USER|JAVA", re.I)),
    ("{{''.__class__.__mro__[2].__subclasses__()}}", "python_object", re.compile(r"__subclasses__|<class", re.I)),
    ("<%= system(\"echo\") %>", "erb_test", re.compile(r"true|false", re.I)),
    ("{{7*'7'}}", "jinja2_test", re.compile(r"7777777")),
    ("{{app.request.server.all|join(',')}}", "twig_server", re.compile(r"HTTP_HOST|SERVER_NAME", re.I)),
]


class SSTIAdapter(VulnTestAdapter):
    capability_id = "ssti_detection"
    tool_name = "ssti"
    description = "Server-Side Template Injection detection via multiple template engine payloads"

    def _run_tests(self, target: str, timeout: int = 120, **kwargs: Any) -> list[VulnTestResult]:
        results: list[VulnTestResult] = []
        params = self._get_params_dict(target)
        if not params:
            return results

        for param_name in params:
            logger.info("SSTI: testing parameter %s on %s", param_name, target)
            result = self._test_ssti(target, param_name)
            if result:
                results.append(result)

        return results
    def _extract_params(self, target: str) -> dict[str, str]:
        return super()._extract_params(target, fallback={"name": "test"})

    def _build_test_url(self, base_url: str, param_name: str, payload: str) -> str:
        parsed = urllib.parse.urlparse(base_url)
        current = dict(urllib.parse.parse_qsl(parsed.query))
        if not current:
            current = {param_name: "1"}
        current[param_name] = payload
        new_query = urllib.parse.urlencode(current)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"

    def _test_ssti(self, target: str, param_name: str) -> VulnTestResult | None:
        for payload, pattern in SSTI_PAYLOADS:
            test_url = self._build_test_url(target, param_name, payload)
            status, body, _ = self._make_request(test_url, timeout=self._timeout)
            if status == 0:
                continue
            if pattern.search(body):
                evidence_snippet = _extract_context(body, pattern.pattern, 150)
                return VulnTestResult(
                    vulnerable=True,
                    vulnerability_type="Server-Side Template Injection",
                    payload=payload,
                    parameter=param_name,
                    evidence=[{
                        "type": "ssti_math_result",
                        "pattern": pattern.pattern,
                        "body_snippet": evidence_snippet,
                    }],
                    confidence=0.85,
                    severity="critical",
                    request=f"GET {test_url}",
                    response=body[:2000],
                    status_code=status,
                )

        for payload, engine_name, engine_pattern in SSTI_ENGINE_PAYLOADS:
            test_url = self._build_test_url(target, param_name, payload)
            status, body, _ = self._make_request(test_url, timeout=self._timeout)
            if status == 0:
                continue
            if engine_pattern.search(body):
                evidence_snippet = _extract_context(body, engine_pattern.pattern, 150)
                return VulnTestResult(
                    vulnerable=True,
                    vulnerability_type=f"Server-Side Template Injection ({engine_name})",
                    payload=payload,
                    parameter=param_name,
                    evidence=[{
                        "type": "ssti_engine_exposure",
                        "engine": engine_name,
                        "pattern": engine_pattern.pattern,
                        "body_snippet": evidence_snippet,
                    }],
                    confidence=0.9 if engine_name in ("flask_config", "spring_env") else 0.75,
                    severity="critical",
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
