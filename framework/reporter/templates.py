from __future__ import annotations

from typing import Any

from framework.reporter.generators import REDACTION_NOTICE, redacted_report


PLATFORM_REQUIREMENTS: dict[str, dict[str, Any]] = {
    "hackerone": {
        "name": "HackerOne",
        "url": "https://hackerone.com",
        "fields": [
            "title", "vulnerability_type", "severity_rating", "cvss_score",
            "cwe_id", "description", "reproduction_steps", "impact",
            "proof_of_concept", "affected_urls", "attachments",
        ],
        "severity_map": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "None"},
        "format": "markdown",
        "notes": "HackerOne uses CVSS v3.1 for severity. Reports should include clear reproduction steps and a Proof of Concept (PoC).",
    },
    "bugcrowd": {
        "name": "Bugcrowd",
        "url": "https://bugcrowd.com",
        "fields": [
            "title", "vulnerability_type", "severity", "cvss_vector",
            "cwe_id", "description", "steps_to_reproduce", "impact",
            "proof_of_concept", "affected_urls", "attachments",
        ],
        "severity_map": {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"},
        "format": "markdown",
        "notes": "Bugcrowd uses priority levels P1-P5. Include CVSS vector string and clear exploitation scenario.",
    },
    "intigriti": {
        "name": "Intigriti",
        "url": "https://intigriti.com",
        "fields": [
            "title", "vulnerability_type", "severity", "cvss_score",
            "cwe_id", "description", "reproduction", "business_impact",
            "proof_of_concept", "affected_endpoints", "attachments",
        ],
        "severity_map": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"},
        "format": "markdown",
        "notes": "Intigriti expects clear business impact assessment and CVSS v3.1 score.",
    },
}

DEFAULT_PLATFORM = {
    "name": "Generic Bug Bounty Platform",
    "url": "",
    "fields": [
        "title", "vulnerability_type", "severity", "description",
        "reproduction_steps", "impact", "proof_of_concept",
        "affected_urls", "attachments",
    ],
    "severity_map": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"},
    "format": "markdown",
    "notes": "",
}


def get_platform_config(platform: str | None) -> dict[str, Any]:
    if platform:
        platform_lower = platform.lower().strip()
        for key, config in PLATFORM_REQUIREMENTS.items():
            if key in platform_lower or platform_lower in key:
                return dict(config)
        for key, config in PLATFORM_REQUIREMENTS.items():
            if any(word in platform_lower for word in key.lower().split()):
                return dict(config)
    return dict(DEFAULT_PLATFORM)


def format_for_platform(
    report: dict[str, Any],
    platform: str | None = None,
) -> dict[str, Any]:
    config = get_platform_config(platform)
    report = redacted_report(report)
    severity_val = report["finding"]["severity"]
    mapped_severity = config["severity_map"].get(severity_val, severity_val.capitalize())

    finding = report.get("finding", {})
    reproduction = finding.get("reproduction", {})
    steps = reproduction.get("steps", [])
    curl = reproduction.get("curl", "")
    impact_info = finding.get("impact", {})

    affected_urls = [finding.get("target_url", "")]
    if "urls" in report:
        affected_urls = report["urls"]
    elif "affected_urls" in report:
        affected_urls = report["affected_urls"]
    elif "target_urls" in report:
        affected_urls = report["target_urls"]

    description_parts = []
    if "description" in finding:
        description_parts.append(finding["description"])
    description_parts.append(finding.get("evidence", {}).get("detail", ""))
    description = "\n\n".join(p for p in description_parts if p)

    body = f"# {finding.get('title', report.get('title', 'Security Vulnerability Report'))}\n\n"
    body += REDACTION_NOTICE + "\n\n"
    body += f"**Vulnerability Type:** {finding.get('name', finding.get('vuln_type', ''))}\n"
    body += f"**Severity:** {mapped_severity}\n"
    body += f"**CVSS Score:** {finding.get('cvss_score', '')} ({finding.get('cvss_vector', '')})\n"
    body += f"**CWE:** {finding.get('cwe_id', '')}\n\n"
    body += "---\n\n"
    body += f"## Description\n\n{description}\n\n"
    body += "## Impact\n\n"
    body += impact_info.get("impact", "") + "\n\n"
    body += impact_info.get("business_risk", "") + "\n\n"
    body += "## Steps to Reproduce\n\n"
    for i, step in enumerate(steps, 1):
        body += f"{i}. {step}\n"
    body += "\n"
    if curl:
        body += f"### Curl Command\n\n```bash\n{curl}\n```\n\n"
    body += "## Affected URLs\n\n"
    for url in affected_urls:
        body += f"- {url}\n"

    output_report = {
        "title": finding.get("title", report.get("title", "Security Vulnerability Report")),
        "vulnerability_type": finding.get("name", finding.get("vuln_type", "")),
        "severity": mapped_severity,
        "cvss_score": finding.get("cvss_score", ""),
        "cvss_vector": finding.get("cvss_vector", ""),
        "cwe_id": finding.get("cwe_id", ""),
        "description": description,
        "impact": impact_info.get("impact", ""),
        "business_impact": impact_info.get("business_risk", ""),
        "reproduction_steps": steps,
        "steps_to_reproduce": steps,
        "reproduction": steps,
        "proof_of_concept": curl or "",
        "affected_urls": affected_urls,
        "affected_endpoints": affected_urls,
        "attachments": [],
        "platform": config["name"],
        "platform_notes": config["notes"],
        "body": body,
    }
    return output_report
