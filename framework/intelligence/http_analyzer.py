from __future__ import annotations

import logging
import re
from typing import Any, NamedTuple

logger = logging.getLogger(__name__)

class HTTPFinding(NamedTuple):
    type: str
    value: str
    confidence: float
    context: str = ""
    metadata: dict[str, Any] = {}

class HTTPResponseAnalyzer:
    def __init__(self):
        # Patterns for sensitive information and framework leakage
        self.leak_patterns = {
            "stack_trace": r"(?i)(stack trace|exception in thread|at\s+[\w.]+\([\w.]+:\d+\))",
            "internal_path": r"(?i)(/home/[a-z_]+/|/var/www/|/etc/passwd|C:\\Windows\\|/app/)",
            "php_error": r"(?i)(PHP Warning|PHP Notice|PHP Fatal error)",
            "django_debug": r"(?i)(Django debug page|Traceback \(most recent call last\))",
            "express_error": r"(?i)(Error: [^:]+ at [^:]+:\d+:\d+)",
            "sql_error": r"(?i)(SQL syntax|mysql_fetch_array|ORA-00933|PostgreSQL query failed)",
        }
        
        self.secret_patterns = {
            "jwt": r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*",
            "api_key": r"(?i)(api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*['\"]([a-zA-Z0-9_\-\.~]{16,})['\"]",
        }

    def analyze(self, response_data: dict[str, Any]) -> list[HTTPFinding]:
        findings: list[HTTPFinding] = []
        
        headers = response_data.get("headers", {})
        body = response_data.get("body", "")
        status_code = response_data.get("status_code", 200)

        # 1. Header Analysis
        findings.extend(self._analyze_headers(headers))
        
        # 2. Status Code Analysis (Redirects)
        if 300 <= status_code < 400:
            location = headers.get("Location", headers.get("location", ""))
            if location:
                findings.append(HTTPFinding("redirect", location, 1.0, context="Status Code", metadata={"status": status_code}))

        # 3. Body Analysis
        if body:
            findings.extend(self._analyze_body(body))
            
        # 4. CORS Analysis
        findings.extend(self._analyze_cors(headers))

        return findings

    def _analyze_headers(self, headers: dict[str, Any]) -> list[HTTPFinding]:
        findings: list[HTTPFinding] = []
        normalized_headers = {k.lower(): v for k, v in headers.items()}
        
        # Security Headers
        security_headers = ["content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options"]
        for sh in security_headers:
            if sh not in normalized_headers:
                findings.append(HTTPFinding("missing_security_header", sh, 0.5, context="Headers"))

        # Cookies
        set_cookie = normalized_headers.get("set-cookie", "")
        if set_cookie:
            if isinstance(set_cookie, list):
                for cookie in set_cookie:
                    findings.extend(self._analyze_cookie(cookie))
            else:
                findings.extend(self._analyze_cookie(set_cookie))
        
        return findings

    def _analyze_cookie(self, cookie_str: str) -> list[HTTPFinding]:
        findings: list[HTTPFinding] = []
        if "HttpOnly" not in cookie_str:
            findings.append(HTTPFinding("insecure_cookie", "Missing HttpOnly", 0.8, context="Cookie"))
        if "Secure" not in cookie_str:
            findings.append(HTTPFinding("insecure_cookie", "Missing Secure", 0.8, context="Cookie"))
        return findings

    def _analyze_cors(self, headers: dict[str, Any]) -> list[HTTPFinding]:
        findings: list[HTTPFinding] = []
        normalized = {k.lower(): v for k, v in headers.items()}
        
        allow_origin = normalized.get("access-control-allow-origin", "")
        if allow_origin == "*":
            findings.append(HTTPFinding("cors_wildcard", "*", 1.0, context="CORS"))
        elif allow_origin and allow_origin != "*":
            # Check for reflected origin (potential vulnerability)
            findings.append(HTTPFinding("cors_configured", allow_origin, 0.5, context="CORS"))

        allow_creds = normalized.get("access-control-allow-credentials", "")
        if str(allow_creds).lower() == "true" and allow_origin == "*":
            findings.append(HTTPFinding("cors_dangerous_combo", "Allow-Origin=* and Allow-Credentials=true", 1.0, context="CORS"))
            
        return findings

    def _analyze_body(self, body: str) -> list[HTTPFinding]:
        findings: list[HTTPFinding] = []
        
        # Leak Detection
        for leak_type, pattern in self.leak_patterns.items():
            if re.search(pattern, body):
                findings.append(HTTPFinding("information_leak", leak_type, 0.9, context="Body"))

        # Secret Detection
        for secret_type, pattern in self.secret_patterns.items():
            for match in re.finditer(pattern, body):
                findings.append(HTTPFinding("secret", secret_type, 0.8, context="Body", metadata={"match": match.group()}))

        # Form Detection
        if "<form" in body.lower():
            findings.append(HTTPFinding("form_exposed", "HTML Form detected", 1.0, context="Body"))
            # Simple regex for CSRF tokens in forms
            csrf_match = re.search(r'name=["\'](?:csrf|xsrf|token)["\']\s*value=["\']([^"\']+)["\']', body, re.IGNORECASE)
            if csrf_match:
                findings.append(HTTPFinding("csrf_token", csrf_match.group(1), 0.9, context="Form"))

        # GraphQL/Swagger Detection
        if "graphql" in body.lower() and ("query" in body.lower() or "mutation" in body.lower()):
            findings.append(HTTPFinding("graphql_response", "GraphQL data detected", 0.9, context="Body"))
        
        if "swagger" in body.lower() or "openapi" in body.lower():
            findings.append(HTTPFinding("api_doc", "Swagger/OpenAPI documentation detected", 1.0, context="Body"))

        # JSONP Detection
        if "callback=" in body.lower() and body.strip().startswith("("):
            findings.append(HTTPFinding("jsonp_endpoint", "JSONP response detected", 0.9, context="Body"))

        return findings

def analyze_http_response(response_data: dict[str, Any]) -> list[HTTPFinding]:
    analyzer = HTTPResponseAnalyzer()
    return analyzer.analyze(response_data)
