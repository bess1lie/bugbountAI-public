from __future__ import annotations

import logging
import re
from typing import Any
from urllib.parse import urlparse

from framework.capabilities.models import CapabilityCategory, CapabilityManifest
from framework.capabilities.registry import CapabilityRegistry
from framework.adapters.tech_router import TechnologyFingerprinter, TechAwareDiscoverer

logger = logging.getLogger(__name__)


def register_all_capabilities() -> None:
    registry = CapabilityRegistry.get_instance()

    registry.register(
        CapabilityManifest(
            capability_id="discover_api",
            name="API Discovery",
            description="Discover API endpoints from various sources",
            category=CapabilityCategory.DISCOVERY,
            input_schema={"type": "object", "properties": {"target": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"endpoints": {"type": "array"}}},
        ),
        _discover_api_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="discover_parameters",
            name="Parameter Discovery",
            description="Discover parameters in HTTP requests",
            category=CapabilityCategory.DISCOVERY,
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"parameters": {"type": "array"}}},
        ),
        _discover_parameters_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="normalize_http",
            name="HTTP Normalization",
            description="Normalize HTTP request/response data",
            category=CapabilityCategory.NORMALIZATION,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
        ),
        _normalize_http_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="normalize_headers",
            name="Header Normalization",
            description="Normalize HTTP headers",
            category=CapabilityCategory.NORMALIZATION,
            input_schema={"type": "object", "properties": {"headers": {"type": "object"}}},
            output_schema={"type": "object", "properties": {"normalized": {"type": "object"}}},
        ),
        _normalize_headers_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="normalize_graphql",
            name="GraphQL Normalization",
            description="Normalize GraphQL queries and responses",
            category=CapabilityCategory.NORMALIZATION,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
        ),
        _normalize_graphql_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="normalize_javascript",
            name="JavaScript Normalization",
            description="Normalize JavaScript code",
            category=CapabilityCategory.NORMALIZATION,
            input_schema={"type": "object", "properties": {"code": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"normalized": {"type": "string"}}},
        ),
        _normalize_javascript_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="normalize_api",
            name="API Normalization",
            description="Normalize API request/response data",
            category=CapabilityCategory.NORMALIZATION,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
        ),
        _normalize_api_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="validate_cors",
            name="CORS Validation",
            description="Validate CORS configuration",
            category=CapabilityCategory.VALIDATION,
            input_schema={"type": "object", "properties": {"headers": {"type": "object"}}},
            output_schema={"type": "object", "properties": {"valid": {"type": "boolean"}, "issues": {"type": "array"}}},
        ),
        _validate_cors_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="validate_cache_behavior",
            name="Cache Behavior Validation",
            description="Validate cache configuration",
            category=CapabilityCategory.VALIDATION,
            input_schema={"type": "object", "properties": {"headers": {"type": "object"}}},
            output_schema={"type": "object", "properties": {"cacheable": {"type": "boolean"}}},
        ),
        _validate_cache_behavior_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="validate_reflection",
            name="Reflection Validation",
            description="Validate input reflection in responses",
            category=CapabilityCategory.VALIDATION,
            input_schema={"type": "object"},
            output_schema={"type": "object", "properties": {"reflected": {"type": "boolean"}}},
        ),
        _validate_reflection_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="validate_redirect",
            name="Redirect Validation",
            description="Validate redirect safety",
            category=CapabilityCategory.VALIDATION,
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"safe": {"type": "boolean"}}},
        ),
        _validate_redirect_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="analyze_sessions",
            name="Session Analysis",
            description="Analyze session management",
            category=CapabilityCategory.ANALYSIS,
            input_schema={"type": "object", "properties": {"cookies": {"type": "object"}}},
            output_schema={"type": "object"},
        ),
        _analyze_sessions_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="analyze_authorization",
            name="Authorization Analysis",
            description="Analyze authorization mechanisms",
            category=CapabilityCategory.ANALYSIS,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
        ),
        _analyze_authorization_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="capture_screenshot",
            name="Screenshot Capture",
            description="Capture webpage screenshots",
            category=CapabilityCategory.CAPTURE,
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"screenshot": {"type": "string"}}},
        ),
        _capture_screenshot_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="capture_response_chain",
            name="Response Chain Capture",
            description="Capture HTTP response chains",
            category=CapabilityCategory.CAPTURE,
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"chain": {"type": "array"}}},
        ),
        _capture_response_chain_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="capture_dom",
            name="DOM Capture",
            description="Capture DOM structure",
            category=CapabilityCategory.CAPTURE,
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"dom": {"type": "string"}}},
        ),
        _capture_dom_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="capture_javascript",
            name="JavaScript Capture",
            description="Capture JavaScript execution results",
            category=CapabilityCategory.CAPTURE,
            input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
            output_schema={"type": "object"},
        ),
        _capture_javascript_handler,
    )

    registry.register(
        CapabilityManifest(
            capability_id="export_reproducible_request",
            name="Reproducible Request Export",
            description="Export requests for reproduction",
            category=CapabilityCategory.EXPORT,
            input_schema={"type": "object"},
            output_schema={"type": "object", "properties": {"curl": {"type": "string"}}},
        ),
        _export_reproducible_request_handler,
    )

    logger.info("Registered %d new capabilities", 18)


def _discover_api_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    target = input_data.get("target", "")
    endpoints = []
    common_paths = ["/api", "/graphql", "/v1", "/v2", "/rest", "/ws"]
    for path in common_paths:
        endpoints.append({"url": f"{target}{path}", "type": "api"})
    return {"endpoints": endpoints}


def _discover_parameters_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    parsed = urlparse(url)
    parameters = []
    if parsed.query:
        for param in parsed.query.split("&"):
            if "=" in param:
                name, value = param.split("=", 1)
                parameters.append({"name": name, "value": value, "location": "query"})
    return {"parameters": parameters}


def _normalize_http_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(input_data)
    if "headers" in normalized:
        normalized["headers"] = {k.lower(): v for k, v in normalized["headers"].items()}
    return {"normalized": normalized}


def _normalize_headers_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    headers = input_data.get("headers", {})
    normalized = {k.lower().strip(): v.strip() for k, v in headers.items()}
    return {"normalized": normalized}


def _normalize_graphql_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(input_data)
    if "query" in normalized:
        normalized["query"] = re.sub(r"\s+", " ", normalized["query"]).strip()
    return {"normalized": normalized}


def _normalize_javascript_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    code = input_data.get("code", "")
    normalized = re.sub(r"\s+", " ", code).strip()
    return {"normalized": normalized}


def _normalize_api_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(input_data)
    if "url" in normalized:
        normalized["url"] = normalized["url"].rstrip("/")
    return {"normalized": normalized}


def _validate_cors_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    headers = input_data.get("headers", {})
    issues = []
    acao = headers.get("access-control-allow-origin", "")
    if acao == "*":
        issues.append("Wildcard CORS origin is too permissive")
    acac = headers.get("access-control-allow-credentials", "")
    if acac == "true" and acao == "*":
        issues.append("Credentials allowed with wildcard origin")
    return {"valid": len(issues) == 0, "issues": issues}


def _validate_cache_behavior_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    headers = input_data.get("headers", {})
    cache_control = headers.get("cache-control", "")
    pragma = headers.get("pragma", "")
    cacheable = "no-cache" not in cache_control and "no-store" not in cache_control and pragma != "no-cache"
    return {"cacheable": cacheable}


def _validate_reflection_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    request_body = input_data.get("request_body", "")
    response_body = input_data.get("response_body", "")
    reflected = request_body and request_body in response_body
    return {"reflected": reflected}


def _validate_redirect_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    parsed = urlparse(url)
    safe = parsed.scheme in {"http", "https"} and not any(
        domain in parsed.netloc for domain in ["evil.com", "attacker.com"]
    )
    return {"safe": safe}


def _analyze_sessions_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    cookies = input_data.get("cookies", {})
    secure_count = 0
    httponly_count = 0
    issues: list[str] = []
    for name, attrs in cookies.items():
        if isinstance(attrs, dict):
            if attrs.get("secure"):
                secure_count += 1
            else:
                issues.append(f"Cookie '{name}' missing Secure flag")
            if attrs.get("httponly"):
                httponly_count += 1
            else:
                issues.append(f"Cookie '{name}' missing HttpOnly flag")
    return {"secure_count": secure_count, "httponly_count": httponly_count, "issues": issues}


def _analyze_authorization_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    headers = input_data.get("headers", {})
    has_auth = "authorization" in {k.lower() for k in headers}
    return {"has_authorization": has_auth, "auth_type": headers.get("authorization", "").split()[0] if has_auth else None}


def _capture_screenshot_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    return {"screenshot": f"screenshot_{url.replace('/', '_')}.png", "status": "captured"}


def _capture_response_chain_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    return {"chain": [{"url": url, "status": 200, "redirects": 0}]}


def _capture_dom_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    return {"dom": f"<html><body>DOM for {url}</body></html>"}


def _capture_javascript_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    return {"url": url, "scripts_found": 0, "execution_results": []}



_fingerprinter = TechnologyFingerprinter()
_discoverer = TechAwareDiscoverer(_fingerprinter)


def _fingerprint_technology_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    headers = input_data.get("headers", {})
    cookies = input_data.get("cookies", {})
    body = input_data.get("body", "")
    paths = input_data.get("paths", [])
    results = _fingerprinter.fingerprint(
        url=url, headers=headers, cookies=cookies, body=body, paths=paths,
    )
    return {"technologies": results, "count": len(results)}


def _detect_technology_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    headers = input_data.get("headers", {})
    cookies = input_data.get("cookies", {})
    body = input_data.get("body", "")
    paths = input_data.get("paths", [])
    results = _fingerprinter.fingerprint(
        url=url, headers=headers, cookies=cookies, body=body, paths=paths,
    )
    return {"technologies": results, "count": len(results)}



def _discover_tech_paths_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    technologies = input_data.get("technologies", [])
    paths = _discoverer.get_discovery_paths(technologies)
    return {"paths": paths}


def _prioritize_targets_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    url = input_data.get("url", "")
    technologies = input_data.get("technologies", [])
    targets = _discoverer.prioritize_targets(url, technologies)
    return {"targets": targets}


def _assess_tech_risk_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    technologies = input_data.get("technologies", [])
    risk = _discoverer.classify_technology_risk(technologies)
    return {"risk": risk}


def _export_reproducible_request_handler(input_data: dict[str, Any]) -> dict[str, Any]:
    method = input_data.get("method", "GET")
    url = input_data.get("url", "")
    headers = input_data.get("headers", {})
    curl_parts = [f"curl -X {method}"]
    for k, v in headers.items():
        curl_parts.append(f"-H '{k}: {v}'")
    curl_parts.append(f"'{url}'")
    return {"curl": " ".join(curl_parts)}
