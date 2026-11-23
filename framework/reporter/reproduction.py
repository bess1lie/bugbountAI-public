from __future__ import annotations

import shlex
from typing import Any
from urllib.parse import urlencode, urlparse, parse_qs


REPRODUCTION_TEMPLATES: dict[str, list[str]] = {
    "SQL Injection": [
        "Navigate to the vulnerable parameter location: {target_url}",
        "Inject the following payload into the vulnerable parameter: `{payload}`",
        "Observe the application response indicating SQL error or data leakage",
        "The application fails to sanitize input, confirmation of SQL injection",
    ],
    "Cross-Site Scripting": [
        "Access the vulnerable page: {target_url}",
        "Inject the following XSS payload: `{payload}`",
        "Observe the JavaScript execution in the browser context",
        "The application reflects the payload without sanitization",
    ],
    "Server-Side Template Injection": [
        "Access the vulnerable endpoint: {target_url}",
        "Submit the payload: `{payload}`",
        "Observe the server response reflecting template engine evaluation",
        "The application processes user input through a template engine without sanitization",
    ],
    "Open Redirect": [
        "Access the vulnerable redirect endpoint: {target_url}",
        "Provide the redirect parameter with an external URL payload: `{payload}`",
        "Observe the application redirecting to the external URL",
        "The application fails to validate redirect destinations",
    ],
    "SSRF": [
        "Access the vulnerable endpoint: {target_url}",
        "Provide an internal URL as the target parameter payload: `{payload}`",
        "Observe the application making a request to the internal resource",
        "The application fails to restrict outbound requests",
    ],
    "Command Injection": [
        "Access the vulnerable endpoint: {target_url}",
        "Submit the command injection payload: `{payload}`",
        "Observe the command execution output in the application response",
        "The application passes user input directly to a system shell",
    ],
    "Local File Inclusion": [
        "Access the vulnerable file inclusion endpoint: {target_url}",
        "Provide the path traversal payload: `{payload}`",
        "Observe the local file contents in the application response",
        "The application fails to validate file paths",
    ],
}

DEFAULT_REPRODUCTION = [
    "Access the vulnerable endpoint: {target_url}",
    "Submit the identified payload: `{payload}`",
    "Observe the application response confirming the vulnerability",
    "The application fails to properly handle user-supplied input",
]


def generate_reproduction_steps(
    vuln_type: str,
    target_url: str,
    payload: str,
    technique: str | None = None,
    confidence: float = 1.0,
    evidence: dict[str, Any] | None = None,
) -> list[str]:
    normalized = vuln_type
    for key in REPRODUCTION_TEMPLATES:
        if key.lower() in normalized.lower() or normalized.lower() in key.lower():
            normalized = key
            break
    else:
        for key in REPRODUCTION_TEMPLATES:
            if any(word in normalized.lower() for word in key.lower().split()):
                normalized = key
                break

    template = REPRODUCTION_TEMPLATES.get(normalized, DEFAULT_REPRODUCTION)
    steps = []
    for step in template:
        steps.append(
            step.format(
                target_url=target_url,
                payload=payload,
                technique=technique or "manual",
            )
        )

    if evidence:
        if "request" in evidence and "response" in evidence:
            steps.append(
                "Confirm the vulnerability by examining the HTTP request and response evidence"
            )
        if "curl" in evidence:
            steps.append(
                "Execute the provided curl command to reproduce the vulnerability independently"
            )

    if confidence < 0.7:
        steps.append(
            "Note: Low confidence finding. Perform manual verification before reporting"
        )

    return steps


def generate_curl_command(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    body: str | None = None,
    payload_param: str | None = None,
    payload_value: str | None = None,
) -> str:
    parts = ["curl"]

    if method.upper() != "GET":
        parts.extend(["-X", method.upper()])

    if headers:
        for key, value in headers.items():
            parts.extend(["-H", f"{key}: {value}"])

    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        parts.extend(["-H", f"Cookie: {cookie_str}"])

    if body:
        parts.extend(["-d", body])
    elif payload_param and payload_value:
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        filtered = {k: v for k, v in params.items() if k != payload_param}
        if method.upper() == "GET":
            new_params = {**filtered, payload_param: payload_value}
            new_qs = urlencode(new_params, doseq=True)
            url = parsed._replace(query=new_qs).geturl()
        else:
            parts.extend(["-d", f"{payload_param}={payload_value}"])

    parts.append(shlex.quote(url))

    return " ".join(parts)


def generate_reproduction_section(
    vuln_type: str,
    target_url: str,
    payload: str,
    technique: str | None = None,
    confidence: float = 1.0,
    evidence: dict[str, Any] | None = None,
    http_method: str = "GET",
    request_headers: dict[str, str] | None = None,
    request_cookies: dict[str, str] | None = None,
    request_body: str | None = None,
) -> dict[str, Any]:
    if evidence and "curl" in evidence:
        curl = evidence["curl"]
    else:
        curl = generate_curl_command(
            url=target_url,
            method=http_method,
            headers=request_headers,
            cookies=request_cookies,
            body=request_body,
            payload_value=payload,
        )

    steps = generate_reproduction_steps(
        vuln_type=vuln_type,
        target_url=target_url,
        payload=payload,
        technique=technique,
        confidence=confidence,
        evidence=evidence,
    )

    return {
        "steps": steps,
        "curl": curl,
        "payload": payload,
        "target_url": target_url,
    }
