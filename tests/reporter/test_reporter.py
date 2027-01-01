from __future__ import annotations

import json
import tempfile

import pytest

from framework.reporter import (
    Reporter,
    ReportFinding,
    ReportMetadata,
    ReportFormat,
    MarkdownGenerator,
    HTMLGenerator,
    JSONGenerator,
    calculate_cvss_score,
    get_severity_from_score,
    generate_reproduction_steps,
    generate_curl_command,
    generate_reproduction_section,
    estimate_business_impact,
    format_for_platform,
    get_platform_config,
    HTTPEvidence,
    ReproductionData,
    ImpactData,
)


@pytest.fixture
def basic_finding() -> ReportFinding:
    return ReportFinding(
        name="Cross-Site Scripting",
        title="Reflected XSS on search endpoint",
        description="The application reflects user input without proper sanitization in the search parameter.",
        severity="high",
        confidence=0.85,
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        cwe_id="CWE-79",
        target_url="https://example.com/search?q=test",
        additional_urls=["https://example.com/search"],
        technique="reflected",
        payload="<script>alert(1)</script>",
        evidence={
            "request": {
                "method": "GET",
                "path": "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                "headers": {"Host": "example.com", "User-Agent": "Mozilla/5.0"},
                "cookies": {"session": "abc123"},
            },
            "response": {
                "status": 200,
                "headers": {"Content-Type": "text/html", "Server": "nginx"},
                "body": "<html><body><script>alert(1)</script></body></html>",
            },
            "detail": "The payload was reflected in the response body at line 42.",
        },
        technologies=[{"name": "nginx", "version": "1.20.1", "type": "web_server"}],
        impact=ImpactData(
            impact="An attacker can execute arbitrary JavaScript in the victim's browser.",
            business_risk="Account takeover, session hijacking, phishing attacks.",
            severity_justification="High severity due to impact on user sessions.",
        ),
        reproduction=ReproductionData(
            steps=[
                "Navigate to https://example.com/search",
                "Inject <script>alert(1)</script> into the q parameter",
                "Observe the script executing in the browser",
            ],
            curl='curl -X GET "https://example.com/search?q=%3Cscript%3Ealert(1)%3C/script%3E"',
            payload="<script>alert(1)</script>",
            target_url="https://example.com/search",
        ),
        http_evidence=HTTPEvidence(
            request_method="GET",
            request_path="/search",
            request_headers={"Host": "example.com"},
            response_status=200,
        ),
    )


class TestReporter:
    def test_generate_report(self, basic_finding) -> None:
        reporter = Reporter()
        metadata = ReportMetadata(
            pipeline_id="pipe1",
            session_id="sess1",
            target="https://example.com",
            generated_at="2024-01-01T00:00:00",
            finding_count=1,
        )
        report = reporter.generate_report(
            finding=basic_finding,
            metadata=metadata,
            title="XSS Report",
        )
        assert report.title == "XSS Report"
        assert report.finding.name == "Cross-Site Scripting"
        assert report.metadata.pipeline_id == "pipe1"
        assert report.metadata.target == "https://example.com"

    def test_generate_report_no_metadata(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(finding=basic_finding)
        assert report.title == "Reflected XSS on search endpoint"
        assert report.finding.name == "Cross-Site Scripting"
        assert report.metadata.generated_at != ""

    def test_generate_report_with_formats(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(
            finding=basic_finding,
            formats=[ReportFormat.MARKDOWN],
        )
        assert report.format == ReportFormat.MARKDOWN
        assert "# Security finding summary" in report.raw_content

    def test_export_markdown(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(finding=basic_finding)
        content = reporter.export_report(report, ReportFormat.MARKDOWN)
        assert "# Security finding summary" in content
        assert "Redacted summary" in content
        assert "CWE-79" in content
        assert "curl" not in content

    def test_export_html(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(finding=basic_finding)
        content = reporter.export_report(report, ReportFormat.HTML)
        assert "<!DOCTYPE html>" in content
        assert "Security finding summary" in content
        assert "CWE-79" in content

    def test_export_json(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(finding=basic_finding)
        content = reporter.export_report(report, ReportFormat.JSON)
        data = json.loads(content)
        assert data["redaction"]["applied"] is True
        assert data["vulnerability"]["cwe_id"] == "CWE-79"
        assert data["vulnerability"]["cvss_score"] == 6.1
        assert data["reproduction"]["steps"] == []

    @pytest.mark.parametrize("fmt", list(ReportFormat))
    def test_export_omits_raw_values(self, basic_finding, fmt, tmp_path) -> None:
        marker = "SYNTHETIC_PRIVATE_MARKER"
        basic_finding.title = f"<img src=x alt={marker}>"
        basic_finding.description = marker
        basic_finding.target_url = f"https://example.invalid/{marker}"
        basic_finding.evidence = {
            "request": {"headers": {"X-Fixture": marker}},
            "response": {"body": marker},
        }
        basic_finding.reproduction.curl = marker
        basic_finding.reproduction.steps = [marker]
        reporter = Reporter()
        report = reporter.generate_report(basic_finding, formats=[fmt])
        path = tmp_path / "report"
        reporter.save_report(report, str(path))
        for content in (
            report.raw_content,
            reporter.export_report(report, fmt),
            path.read_text(),
            report.platform_formats.generic,
        ):
            assert marker not in content
            assert "<img" not in content
            assert "Redacted summary" in content
        assert basic_finding.evidence["request"]["headers"]["X-Fixture"] == marker

    def test_save_report(self, basic_finding) -> None:
        reporter = Reporter()
        with tempfile.TemporaryDirectory() as tmpdir:
            report = reporter.generate_report(finding=basic_finding)
            filepath = f"{tmpdir}/report.md"
            result = reporter.save_report(report, filepath, ReportFormat.MARKDOWN)
            assert result == filepath
            with open(filepath) as f:
                content = f.read()
            assert "Security finding summary" in content

    def test_get_last_report(self, basic_finding) -> None:
        reporter = Reporter()
        assert reporter.get_last_report() is None
        r1 = reporter.generate_report(finding=basic_finding)
        assert reporter.get_last_report() is r1

    def test_get_all_reports(self, basic_finding) -> None:
        reporter = Reporter()
        assert reporter.get_all_reports() == []
        r1 = reporter.generate_report(finding=basic_finding)
        r2 = reporter.generate_report(finding=basic_finding)
        assert len(reporter.get_all_reports()) == 2
        assert reporter.get_all_reports() == [r1, r2]

    def test_clear_reports(self, basic_finding) -> None:
        reporter = Reporter()
        reporter.generate_report(finding=basic_finding)
        assert len(reporter.get_all_reports()) == 1
        reporter.clear_reports()
        assert reporter.get_all_reports() == []

    def test_generate_compat(self, basic_finding) -> None:
        reporter = Reporter()
        reporter.generate_report(finding=basic_finding)
        path = reporter.generate("markdown")
        assert path.endswith(".md")
        with open(path) as f:
            content = f.read()
        assert "Redacted summary" in content

    def test_platform_formats(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(finding=basic_finding)
        assert report.platform_formats.hackerone != ""
        assert report.platform_formats.bugcrowd != ""
        assert report.platform_formats.intigriti != ""
        assert report.platform_formats.generic != ""

    def test_report_without_formats_specified(self, basic_finding) -> None:
        reporter = Reporter()
        report = reporter.generate_report(
            finding=basic_finding,
            formats=[ReportFormat.MARKDOWN, ReportFormat.HTML, ReportFormat.JSON],
        )
        # Only the last format is stored in report.format
        assert report.raw_content != ""


class TestMarkdownGenerator:
    def test_generate(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {
            "title": "XSS Report",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01", "pipeline_id": "p1"},
        }
        gen = MarkdownGenerator()
        content = gen.generate(report_data)
        assert "# Security finding summary" in content
        assert "Redacted summary" in content
        assert "CWE-79" in content
        assert "curl" not in content

    def test_generate_with_evidence(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {
            "title": "Test",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01"},
        }
        gen = MarkdownGenerator()
        content = gen.generate(report_data)
        assert "HTTP evidence" in content
        assert "curl" not in content

    def test_generate_empty_impact(self) -> None:
        finding = ReportFinding(name="Test", title="Test Finding")
        finding_dict = _finding_to_dict(finding)
        report_data = {
            "title": "Test",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01"},
        }
        gen = MarkdownGenerator()
        content = gen.generate(report_data)
        assert "# Security finding summary" in content


class TestHTMLGenerator:
    def test_generate(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {
            "title": "XSS Report",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01"},
        }
        gen = HTMLGenerator()
        content = gen.generate(report_data)
        assert "<!DOCTYPE html>" in content
        assert "Security finding summary" in content
        assert "CWE-79" in content

    def test_generate_empty(self) -> None:
        finding = ReportFinding(name="Test", title="Empty")
        finding_dict = _finding_to_dict(finding)
        report_data = {
            "title": "Empty Report",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01"},
        }
        gen = HTMLGenerator()
        content = gen.generate(report_data)
        assert "<!DOCTYPE html>" in content


class TestJSONGenerator:
    def test_generate(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {
            "title": "XSS Report",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01"},
        }
        gen = JSONGenerator()
        content = gen.generate(report_data)
        data = json.loads(content)
        assert data["redaction"]["applied"] is True
        assert data["vulnerability"]["cwe_id"] == "CWE-79"

    def test_generate_empty(self) -> None:
        finding = ReportFinding(name="Test", title="Empty")
        finding_dict = _finding_to_dict(finding)
        report_data = {
            "title": "Empty Report",
            "finding": finding_dict,
            "metadata": {"generated_at": "2024-01-01"},
        }
        gen = JSONGenerator()
        content = gen.generate(report_data)
        data = json.loads(content)
        assert data["vulnerability"]["confidence"] == 0


class TestCVSS:
    def test_cvss_sql_injection(self) -> None:
        score, vector = calculate_cvss_score("SQL Injection")
        assert vector.startswith("CVSS:3.1/")
        assert "AV:N" in vector
        assert "PR:N" in vector
        assert score >= 7.0

    def test_cvss_xss(self) -> None:
        score, vector = calculate_cvss_score("Cross-Site Scripting")
        assert "UI:R" in vector
        assert "S:C" in vector

    def test_cvss_open_redirect(self) -> None:
        score, vector = calculate_cvss_score("Open Redirect")
        assert score < 5.0

    def test_cvss_command_injection(self) -> None:
        score, vector = calculate_cvss_score("Command Injection")
        assert "AV:N" in vector
        assert score >= 8.0

    def test_cvss_with_custom_metrics(self) -> None:
        score, vector = calculate_cvss_score(
            "SQL Injection",
            custom_metrics={"av": "local", "pr": "high"},
        )
        assert "AV:L" in vector
        assert "PR:H" in vector

    def test_cvss_with_confidence_impact(self) -> None:
        score_low, _ = calculate_cvss_score("SQL Injection", confidence=0.3, business_impact=0.3)
        score_high, _ = calculate_cvss_score("SQL Injection", confidence=1.0, business_impact=1.0)
        assert score_low < score_high

    def test_severity_from_score(self) -> None:
        assert get_severity_from_score(9.5) == "critical"
        assert get_severity_from_score(8.0) == "high"
        assert get_severity_from_score(5.5) == "medium"
        assert get_severity_from_score(2.0) == "low"
        assert get_severity_from_score(0.0) == "info"

    def test_unknown_vuln_type_defaults(self) -> None:
        score, vector = calculate_cvss_score("Unknown Vulnerability Type")
        assert vector.startswith("CVSS:3.1/")
        assert score > 0


class TestReproduction:
    def test_generate_steps_sqli(self) -> None:
        steps = generate_reproduction_steps(
            vuln_type="SQL Injection",
            target_url="https://example.com/page?id=1",
            payload="' OR 1=1 --",
        )
        assert len(steps) >= 3
        assert any("payload" in s.lower() for s in steps)
        assert any("https://example.com/page?id=1" in s for s in steps)

    def test_generate_steps_xss(self) -> None:
        steps = generate_reproduction_steps(
            vuln_type="Cross-Site Scripting",
            target_url="https://example.com/search",
            payload="<script>alert(1)</script>",
        )
        assert len(steps) >= 3
        assert any("XSS" in s or "script" in s.lower() for s in steps)

    def test_generate_steps_unknown(self) -> None:
        steps = generate_reproduction_steps(
            vuln_type="Random Bug",
            target_url="https://example.com",
            payload="test",
        )
        assert len(steps) >= 3

    def test_low_confidence_steps(self) -> None:
        steps = generate_reproduction_steps(
            vuln_type="SQL Injection",
            target_url="https://example.com",
            payload="test",
            confidence=0.5,
        )
        assert any("manual" in s.lower() for s in steps)

    def test_generate_curl(self) -> None:
        curl = generate_curl_command(
            url="https://example.com/search?q=test",
            method="GET",
            headers={"User-Agent": "Mozilla/5.0"},
            cookies={"session": "abc"},
            payload_param="q",
            payload_value="<script>alert(1)</script>",
        )
        assert curl.startswith("curl")
        assert "example.com" in curl
        assert "script" in curl

    def test_generate_curl_post(self) -> None:
        curl = generate_curl_command(
            url="https://example.com/api/login",
            method="POST",
            headers={"Content-Type": "application/json"},
            body='{"username":"admin"}',
        )
        assert "-X POST" in curl
        assert "-d" in curl

    def test_generate_reproduction_section(self) -> None:
        section = generate_reproduction_section(
            vuln_type="SQL Injection",
            target_url="https://example.com/page?id=1",
            payload="' OR 1=1 --",
        )
        assert "steps" in section
        assert "curl" in section
        assert "payload" in section
        assert len(section["steps"]) >= 3
        assert "curl" in section["curl"]


class TestImpact:
    def test_impact_sql_injection(self) -> None:
        impact = estimate_business_impact("SQL Injection", "https://example.com")
        assert impact["impact"] != ""
        assert impact["business_risk"] != ""
        assert "cvss_impact" in impact

    def test_impact_with_industry(self) -> None:
        impact = estimate_business_impact(
            "SQL Injection", "https://example.com",
            industry="finance",
        )
        assert "industry_risk" in impact

    def test_impact_with_data_sensitivity(self) -> None:
        impact = estimate_business_impact(
            "SQL Injection", "https://example.com",
            data_sensitivity="pii",
        )
        assert "data_sensitivity_risk" in impact

    def test_impact_cvss_severity(self) -> None:
        impact = estimate_business_impact("SSRF", "https://example.com", cvss_score=9.5)
        assert "Critical" in impact["severity_justification"]

        impact_low = estimate_business_impact("SSRF", "https://example.com", cvss_score=2.0)
        assert "Low" in impact_low["severity_justification"]

    def test_impact_unknown_vuln(self) -> None:
        impact = estimate_business_impact("Unknown Vuln", "https://example.com")
        assert "impact" in impact
        assert "business_risk" in impact


class TestTemplates:
    def test_get_platform_config_hackerone(self) -> None:
        config = get_platform_config("hackerone")
        assert config["name"] == "HackerOne"
        assert "fields" in config

    def test_get_platform_config_bugcrowd(self) -> None:
        config = get_platform_config("bugcrowd")
        assert config["name"] == "Bugcrowd"

    def test_get_platform_config_intigriti(self) -> None:
        config = get_platform_config("intigriti")
        assert config["name"] == "Intigriti"

    def test_get_platform_config_none(self) -> None:
        config = get_platform_config(None)
        assert config["name"] == "Generic Bug Bounty Platform"

    def test_get_platform_config_unknown(self) -> None:
        config = get_platform_config("unknown")
        assert config["name"] == "Generic Bug Bounty Platform"

    def test_format_for_hackerone(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {"title": "Test", "finding": finding_dict}
        fmt = format_for_platform(report_data, "hackerone")
        assert fmt["platform"] == "HackerOne"
        assert "body" in fmt
        assert "Redacted summary" in fmt["body"]

    def test_format_for_bugcrowd(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {"title": "Test", "finding": finding_dict}
        fmt = format_for_platform(report_data, "bugcrowd")
        assert fmt["platform"] == "Bugcrowd"

    def test_format_for_generic(self, basic_finding) -> None:
        finding_dict = _finding_to_dict(basic_finding)
        report_data = {"title": "Test", "finding": finding_dict}
        fmt = format_for_platform(report_data, None)
        assert fmt["platform"] == "Generic Bug Bounty Platform"


# ---- Helper ----
def _finding_to_dict(finding: ReportFinding) -> dict:
    return {
        "name": finding.name,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "cwe_id": finding.cwe_id,
        "target_url": finding.target_url,
        "additional_urls": finding.additional_urls,
        "technique": finding.technique,
        "payload": finding.payload,
        "evidence": finding.evidence,
        "technologies": finding.technologies,
        "impact": {
            "impact": finding.impact.impact,
            "business_risk": finding.impact.business_risk,
            "data_sensitivity_risk": finding.impact.data_sensitivity_risk,
            "industry_risk": finding.impact.industry_risk,
            "severity_justification": finding.impact.severity_justification,
        },
        "reproduction": {
            "steps": finding.reproduction.steps,
            "curl": finding.reproduction.curl,
            "payload": finding.reproduction.payload,
            "target_url": finding.reproduction.target_url,
        },
    }
