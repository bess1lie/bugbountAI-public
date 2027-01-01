from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any


REDACTION_NOTICE = (
    "Redacted summary. Free text, addresses, identifiers, HTTP evidence and "
    "reproduction details were omitted. Ratings are supplied by the source."
)


def _bounded_rating(value: Any, maximum: int) -> int | float | None:
    if type(value) in (int, float) and 0 <= value <= maximum:
        return value
    return None


def redacted_report(report: dict[str, Any]) -> dict[str, Any]:
    """Build an export view without copying arbitrary text or nested objects."""
    finding = report.get("finding")
    if not isinstance(finding, dict):
        finding = {}
    severity = finding.get("severity")
    cwe_id = finding.get("cwe_id")
    return {
        "title": "Security finding summary",
        "finding": {
            "severity": severity if isinstance(severity, str) and severity in (
                "critical", "high", "medium", "low", "info",
            ) else "unknown",
            "cwe_id": cwe_id if isinstance(cwe_id, str)
            and re.fullmatch(r"CWE-[1-9][0-9]{0,4}", cwe_id) else "",
            "cvss_score": _bounded_rating(finding.get("cvss_score"), 10),
            "confidence": _bounded_rating(finding.get("confidence"), 1),
        },
    }


def render_hypothesis_summary(state: Any) -> str:
    """Render saved hypothesis ratings using the same export projection."""
    if not isinstance(state, dict):
        raise ValueError("Invalid hypothesis state")
    entries = state.get("_hg_hypotheses", {})
    if not isinstance(entries, dict):
        raise ValueError("Invalid hypothesis records")

    lines = ["# Hypothesis summary", "", REDACTION_NOTICE, ""]
    count = 0
    for entry in entries.values():
        if not isinstance(entry, dict):
            continue
        finding = redacted_report({"finding": entry})["finding"]
        confidence = finding["confidence"]
        label = "unrated" if confidence is None else f"{confidence:.0%}"
        count += 1
        lines.append(f"- Hypothesis {count} · Confidence: {label}")

    lines.extend(("", f"Total hypotheses: {count}"))
    return "\n".join(lines)


def _escape_html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _severity_color(severity: str) -> str:
    colors = {
        "critical": "#dc3545",
        "high": "#fd7e14",
        "medium": "#ffc107",
        "low": "#28a745",
        "info": "#17a2b8",
        "none": "#6c757d",
    }
    return colors.get(severity.lower(), "#6c757d")


def _format_evidence_markdown(evidence: dict[str, Any] | None) -> str:
    if not evidence:
        return ""
    md = ""
    if "request" in evidence:
        req = evidence["request"]
        if isinstance(req, str):
            md += f"### Request\n\n```http\n{req}\n```\n\n"
        elif isinstance(req, dict):
            method = req.get("method", "GET")
            path = req.get("path", "/")
            headers = req.get("headers", {})
            body = req.get("body", "")
            cookie = req.get("cookies", {})
            req_lines = [f"{method} {path} HTTP/1.1"]
            for k, v in headers.items():
                req_lines.append(f"{k}: {v}")
            if cookie:
                cookie_str = "; ".join(f"{k}={v}" for k, v in cookie.items())
                req_lines.append(f"Cookie: {cookie_str}")
            if body:
                req_lines.append("")
                req_lines.append(str(body))
            md += f"### Request\n\n```http\n{chr(10).join(req_lines)}\n```\n\n"
    if "response" in evidence:
        resp = evidence["response"]
        if isinstance(resp, str):
            md += f"### Response\n\n```http\n{resp}\n```\n\n"
        elif isinstance(resp, dict):
            status = resp.get("status", 200)
            headers = resp.get("headers", {})
            body = resp.get("body", "")
            resp_lines = [f"HTTP/1.1 {status}"]
            for k, v in headers.items():
                resp_lines.append(f"{k}: {v}")
            if body:
                resp_lines.append("")
                resp_lines.append(str(body)[:2000])
            md += f"### Response\n\n```http\n{chr(10).join(resp_lines)}\n```\n\n"
    if "detail" in evidence and evidence["detail"]:
        md += f"### Details\n\n{evidence['detail']}\n\n"
    return md


class MarkdownGenerator:
    def generate(self, report: dict[str, Any]) -> str:
        report = redacted_report(report)
        finding = report["finding"]
        metadata = report.get("metadata", {})
        impact_info = finding.get("impact", {})
        reproduction = finding.get("reproduction", {})
        evidence = finding.get("evidence", {})
        tech = finding.get("technologies", [])

        cvss_score = finding.get("cvss_score", "N/A")
        cvss_vector = finding.get("cvss_vector", "")
        cwe = finding.get("cwe_id", "")
        severity = finding.get("severity", "medium")
        vuln_type = finding.get("name", finding.get("vuln_type", "Unknown"))

        md = []
        md.append(f"# {finding.get('title', report.get('title', 'Security Finding'))}")
        md.append("")
        md.append(REDACTION_NOTICE)
        md.append("")
        md.append("## Overview")
        md.append("")
        md.append("| Field | Value |")
        md.append("|---|---|")
        md.append(f"| **Vulnerability Type** | {vuln_type} |")
        md.append(f"| **Severity** | {severity.upper()} |")
        md.append(f"| **CVSS Score** | {cvss_score} |")
        md.append(f"| **CVSS Vector** | {cvss_vector} |")
        md.append(f"| **CWE ID** | {cwe} |")
        md.append(f"| **Target URL** | {finding.get('target_url', 'N/A')} |")
        md.append(f"| **Technique** | {finding.get('technique', 'N/A')} |")
        md.append(f"| **Confidence** | {finding.get('confidence', 0)} |")
        if "additional_urls" in finding and finding["additional_urls"]:
            md.append(f"| **Additional URLs** | {', '.join(finding['additional_urls'][:5])} |")
        md.append(f"| **Reported** | {metadata.get('generated_at', datetime.now(timezone.utc).isoformat())} |")
        md.append("")

        if tech:
            md.append("## Detected Technologies")
            md.append("")
            md.append("| Technology | Version | Category |")
            md.append("|---|---|---|")
            for t in tech:
                md.append(f"| {t.get('name', '')} | {t.get('version', 'N/A')} | {t.get('type', 'N/A')} |")
            md.append("")

        desc = finding.get("description", "")
        if desc:
            md.append("## Description")
            md.append("")
            md.append(desc)
            md.append("")

        md.append("## Impact Assessment")
        md.append("")
        md.append(impact_info.get("impact", ""))
        md.append("")
        md.append(impact_info.get("business_risk", ""))
        md.append("")
        if "data_sensitivity_risk" in impact_info:
            md.append(f"**Data Sensitivity Risk:** {impact_info['data_sensitivity_risk']}")
            md.append("")
        if "industry_risk" in impact_info:
            md.append(f"**Industry Risk:** {impact_info['industry_risk']}")
            md.append("")
        if "severity_justification" in impact_info:
            md.append(f"**Severity Justification:** {impact_info['severity_justification']}")
            md.append("")

        steps = reproduction.get("steps", [])
        if steps:
            md.append("## Steps to Reproduce")
            md.append("")
            for i, step in enumerate(steps, 1):
                md.append(f"{i}. {step}")
            md.append("")

        curl = reproduction.get("curl", "")
        if curl:
            md.append("### Curl Command")
            md.append("")
            md.append("```bash")
            md.append(curl)
            md.append("```")
            md.append("")

        payload = reproduction.get("payload", finding.get("payload", ""))
        if payload:
            md.append(f"**Payload Used:** `{payload}`")
            md.append("")

        ev_md = _format_evidence_markdown(evidence)
        if ev_md:
            md.append("## Evidence")
            md.append("")
            md.append(ev_md)

        if curl:
            md.append("## Proof of Concept")
            md.append("")
            md.append("Execute the following command to reproduce the vulnerability:")
            md.append("")
            md.append("```bash")
            md.append(curl)
            md.append("```")
            md.append("")

        md.append("---")
        md.append("")
        md.append(f"*Report generated by Bug Bounty Intelligence System at {metadata.get('generated_at', datetime.now(timezone.utc).isoformat())}*")
        md.append("")

        return "\n".join(md)


class HTMLGenerator:
    def generate(self, report: dict[str, Any]) -> str:
        report = redacted_report(report)
        finding = report["finding"]
        metadata = report.get("metadata", {})
        impact_info = finding.get("impact", {})
        reproduction = finding.get("reproduction", {})
        evidence = finding.get("evidence", {})

        title = _escape_html(finding.get("title", report.get("title", "Security Finding")))
        vuln_type = _escape_html(finding.get("name", finding.get("vuln_type", "Unknown")))
        severity = finding.get("severity", "medium")
        cvss_score = finding.get("cvss_score", "N/A")
        cvss_vector = _escape_html(finding.get("cvss_vector", ""))
        cwe = _escape_html(finding.get("cwe_id", ""))
        target = _escape_html(finding.get("target_url", "N/A"))
        conf = finding.get("confidence", 0)
        desc = _escape_html(finding.get("description", ""))
        scolor = _severity_color(severity)
        payload = _escape_html(reproduction.get("payload", finding.get("payload", "")))
        steps = reproduction.get("steps", [])
        curl_cmd = _escape_html(reproduction.get("curl", ""))
        tech = finding.get("technologies", [])

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; max-width: 960px; margin: 0 auto; padding: 20px; }}
  h1 {{ color: #1a1a2e; border-bottom: 2px solid {scolor}; padding-bottom: 8px; }}
  h2 {{ color: #16213e; margin-top: 30px; }}
  h3 {{ color: #0f3460; }}
  .severity-badge {{ display: inline-block; background: {scolor}; color: #fff; padding: 4px 12px; border-radius: 4px; font-weight: 700; font-size: 14px; }}
  table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
  th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: left; }}
  th {{ background: #f5f5f5; font-weight: 600; }}
  pre {{ background: #1e1e1e; color: #d4d4d4; padding: 12px; border-radius: 4px; overflow-x: auto; }}
  code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 3px; font-size: 13px; }}
  pre code {{ background: transparent; padding: 0; color: inherit; }}
  .meta {{ color: #666; font-size: 14px; margin-top: 30px; border-top: 1px solid #ddd; padding-top: 10px; }}
  .payload {{ background: #fff3cd; border: 1px solid #ffc107; padding: 8px 12px; border-radius: 4px; margin: 10px 0; }}
  @media print {{ body {{ max-width: none; }} pre {{ page-break-inside: avoid; }} }}
</style>
</head>
<body>
<h1>{title}</h1>
<p>{REDACTION_NOTICE}</p>
<p><span class="severity-badge">{severity.upper()}</span> CVSS {_escape_html(str(cvss_score))}</p>

<h2>Overview</h2>
<table>
<tr><th>Field</th><th>Value</th></tr>
<tr><td>Vulnerability Type</td><td>{vuln_type}</td></tr>
<tr><td>Severity</td><td>{severity.upper()}</td></tr>
<tr><td>CVSS Score</td><td>{cvss_score}</td></tr>
<tr><td>CVSS Vector</td><td><code>{cvss_vector}</code></td></tr>
<tr><td>CWE ID</td><td>{cwe}</td></tr>
<tr><td>Target URL</td><td><code>{target}</code></td></tr>
<tr><td>Confidence</td><td>{conf}</td></tr>
</table>

"""
        if tech:
            html += "<h2>Detected Technologies</h2>\n<table>\n<tr><th>Technology</th><th>Version</th><th>Category</th></tr>\n"
            for t in tech:
                name = _escape_html(t.get("name", ""))
                ver = _escape_html(t.get("version", "N/A"))
                cat = _escape_html(t.get("type", "N/A"))
                html += f"<tr><td>{name}</td><td>{ver}</td><td>{cat}</td></tr>\n"
            html += "</table>\n"

        if desc:
            html += "<h2>Description</h2>\n<p>" + desc.replace("\n", "<br>") + "</p>\n"

        html += "<h2>Impact Assessment</h2>\n"
        html += "<p>" + _escape_html(impact_info.get("impact", "")).replace("\n", "<br>") + "</p>\n"
        html += "<p>" + _escape_html(impact_info.get("business_risk", "")).replace("\n", "<br>") + "</p>\n"
        if "data_sensitivity_risk" in impact_info:
            html += "<p><strong>Data Sensitivity Risk:</strong> " + _escape_html(impact_info["data_sensitivity_risk"]) + "</p>\n"
        if "industry_risk" in impact_info:
            html += "<p><strong>Industry Risk:</strong> " + _escape_html(impact_info["industry_risk"]) + "</p>\n"
        if "severity_justification" in impact_info:
            html += "<p><strong>Severity Justification:</strong> " + _escape_html(impact_info["severity_justification"]) + "</p>\n"

        if steps:
            html += "<h2>Steps to Reproduce</h2>\n<ol>\n"
            for step in steps:
                html += f"<li>{_escape_html(step)}</li>\n"
            html += "</ol>\n"

        if curl_cmd:
            html += "<h3>Curl Command</h3>\n<pre><code>" + curl_cmd + "</code></pre>\n"

        if payload:
            html += "<div class=\"payload\"><strong>Payload:</strong> <code>" + payload + "</code></div>\n"

        if evidence:
            html += "<h2>Evidence</h2>\n"
            if "request" in evidence:
                req = evidence["request"]
                if isinstance(req, dict):
                    method = req.get("method", "GET")
                    path = _escape_html(req.get("path", "/"))
                    hdrs = req.get("headers", {})
                    body = _escape_html(req.get("body", ""))
                    cookies = req.get("cookies", {})
                    req_text = f"{method} {path} HTTP/1.1\\n"
                    for k, v in hdrs.items():
                        req_text += f"{_escape_html(k)}: {_escape_html(v)}\\n"
                    if cookies:
                        cs = "; ".join(f"{k}={v}" for k, v in cookies.items())
                        req_text += f"Cookie: {_escape_html(cs)}\\n"
                    if body:
                        req_text += "\\n" + body
                    html += "<h3>Request</h3>\n<pre><code>" + req_text + "</code></pre>\n"
            if "response" in evidence:
                resp = evidence["response"]
                if isinstance(resp, dict):
                    status = resp.get("status", 200)
                    hdrs = resp.get("headers", {})
                    body = _escape_html(resp.get("body", ""))[:2000]
                    resp_text = f"HTTP/1.1 {status}\\n"
                    for k, v in hdrs.items():
                        resp_text += f"{_escape_html(k)}: {_escape_html(v)}\\n"
                    if body:
                        resp_text += "\\n" + body
                    html += "<h3>Response</h3>\n<pre><code>" + resp_text + "</code></pre>\n"
            if "detail" in evidence and evidence["detail"]:
                html += "<h3>Details</h3>\n<p>" + _escape_html(evidence["detail"]).replace("\n", "<br>") + "</p>\n"

        if curl_cmd:
            html += "<h2>Proof of Concept</h2>\n<p>Execute the following command to reproduce the vulnerability:</p>\n<pre><code>" + curl_cmd + "</code></pre>\n"

        html += f"""
<div class="meta">
<p>Report generated by Bug Bounty Intelligence System at {_escape_html(metadata.get('generated_at', datetime.now(timezone.utc).isoformat()))}</p>
</div>
</body>
</html>"""
        return html


class JSONGenerator:
    def generate(self, report: dict[str, Any]) -> str:
        report = redacted_report(report)
        finding = report["finding"]
        metadata = report.get("metadata", {})

        output = {
            "redaction": {"applied": True, "notice": REDACTION_NOTICE},
            "report": {
                "title": finding.get("title", report.get("title", "Security Finding")),
                "generated_at": metadata.get("generated_at", datetime.now(timezone.utc).isoformat()),
                "framework_version": metadata.get("framework_version", ""),
            },
            "vulnerability": {
                "type": finding.get("name", finding.get("vuln_type", "Unknown")),
                "severity": finding.get("severity", "medium"),
                "cvss_score": finding.get("cvss_score", 0),
                "cvss_vector": finding.get("cvss_vector", ""),
                "cwe_id": finding.get("cwe_id", ""),
                "target_url": finding.get("target_url", ""),
                "additional_urls": finding.get("additional_urls", []),
                "technique": finding.get("technique", ""),
                "confidence": finding.get("confidence", 0),
                "payload": finding.get("payload", ""),
            },
            "description": finding.get("description", ""),
            "impact": {
                "description": finding.get("impact", {}).get("impact", ""),
                "business_risk": finding.get("impact", {}).get("business_risk", ""),
                "data_sensitivity_risk": finding.get("impact", {}).get("data_sensitivity_risk", ""),
                "industry_risk": finding.get("impact", {}).get("industry_risk", ""),
                "severity_justification": finding.get("impact", {}).get("severity_justification", ""),
            },
            "reproduction": {
                "steps": finding.get("reproduction", {}).get("steps", []),
                "curl": finding.get("reproduction", {}).get("curl", ""),
            },
            "evidence": {
                "request": finding.get("evidence", {}).get("request", {}),
                "response": finding.get("evidence", {}).get("response", {}),
                "detail": finding.get("evidence", {}).get("detail", ""),
            },
            "technologies": finding.get("technologies", []),
            "metadata": {
                "pipeline_id": metadata.get("pipeline_id", ""),
                "session_id": metadata.get("session_id", ""),
                "target": metadata.get("target", ""),
                "duration_seconds": metadata.get("duration_seconds", 0),
                "finding_count": metadata.get("finding_count", 1),
            },
        }
        return json.dumps(output, indent=2, default=str)
