from __future__ import annotations

import pytest
from framework.adapters.sqli import SQLiAdapter
from framework.adapters.ssrf import SSRFAdapter
from framework.adapters.cmdi import CommandInjectionAdapter
from framework.adapters.lfi import LFIAdapter
from framework.adapters.oob import OOBDetectionAdapter
from framework.adapters.xss import XSSAdapter
from framework.adapters.ssti import SSTIAdapter
from framework.adapters.open_redirect import OpenRedirectAdapter
from framework.adapters.vuln_base import VulnTestResult


class TestSQLiAdapter:
    def test_capability_id(self):
        a = SQLiAdapter()
        assert a.capability_id == "sqli_detection"
        assert a.tool_name == "sqli"

    def test_validate_target(self):
        a = SQLiAdapter()
        assert a.validate_target("https://example.com/page?id=1")
        assert a.validate_target("http://example.com/test")
        assert not a.validate_target("")
        assert not a.validate_target("example.com")

    def test_extract_params(self):
        a = SQLiAdapter()
        params = a._extract_params("https://example.com/page?id=1&name=test")
        assert params == {"id": "1", "name": "test"}

    def test_extract_params_no_query(self):
        a = SQLiAdapter()
        params = a._extract_params("https://example.com/page")
        assert params == {"id": "1"}

    def test_build_test_url(self):
        a = SQLiAdapter()
        url = a._build_test_url("https://example.com/page?id=1", "id", "' OR '1'='1")
        assert url.startswith("https://example.com/page?id=")
        assert "%27" in url  # URL-encoded single quote

    def test_run_invalid_target(self):
        a = SQLiAdapter()
        result = a.run("not-a-url")
        assert not result.success
        assert "Invalid target" in (result.error or "")


class TestXSSAdapter:
    def test_capability_id(self):
        a = XSSAdapter()
        assert a.capability_id == "xss_detection"
        assert a.tool_name == "xss"

    def test_validate_target(self):
        a = XSSAdapter()
        assert a.validate_target("https://example.com/search?q=test")
        assert not a.validate_target("example.com")

    def test_extract_params(self):
        a = XSSAdapter()
        params = a._extract_params("https://example.com/search?q=hello&s=world")
        assert "q" in params
        assert "s" in params

    def test_build_test_url(self):
        a = XSSAdapter()
        url = a._build_test_url("https://example.com/search?q=test", "q", "<script>alert(1)</script>")
        assert url.startswith("https://example.com/search?q=")


class TestSSTIAdapter:
    def test_capability_id(self):
        a = SSTIAdapter()
        assert a.capability_id == "ssti_detection"

    def test_validate_target(self):
        a = SSTIAdapter()
        assert a.validate_target("https://example.com/page?name=test")
        assert not a.validate_target("not-a-url")

    def test_extract_params(self):
        a = SSTIAdapter()
        params = a._extract_params("https://example.com/page?name=John")
        assert params == {"name": "John"}


class TestOpenRedirectAdapter:
    def test_capability_id(self):
        a = OpenRedirectAdapter()
        assert a.capability_id == "open_redirect_detection"

    def test_validate_target(self):
        a = OpenRedirectAdapter()
        assert a.validate_target("https://example.com/redirect?url=https://evil.com")
        assert not a.validate_target("not-a-url")

    def test_redirect_param_names(self):
        from framework.adapters.open_redirect import REDIRECT_PARAMS
        assert "url" in REDIRECT_PARAMS
        assert "next" in REDIRECT_PARAMS
        assert "redirect" in REDIRECT_PARAMS

    def test_extract_params(self):
        a = OpenRedirectAdapter()
        params = a._extract_params("https://example.com/go?url=https://evil.com")
        assert params == {"url": "https://evil.com"}


class TestVulnTestResult:
    def test_to_dict(self):
        r = VulnTestResult(
            vulnerable=True,
            vulnerability_type="SQL Injection",
            payload="' OR 1=1 --",
            parameter="id",
            evidence=[{"type": "error", "detail": "MySQL syntax error"}],
            confidence=0.85,
            severity="critical",
            request="GET /test?id=' OR 1=1 --",
            response="Error: MySQL syntax",
            status_code=500,
        )
        assert r.curl_command == ""
        assert r.raw_request == ""
        assert r.raw_response == ""
        assert r.duration_seconds == 0.0
        d = r.to_dict()
        assert d["vulnerable"] is True
        assert d["vulnerability_type"] == "SQL Injection"
        assert d["confidence"] == 0.85
        assert d["severity"] == "critical"
        assert d["status_code"] == 500
        assert d["curl_command"] == ""
        assert d["raw_request"] == ""
        assert d["raw_response"] == ""
        assert d["duration_seconds"] == 0.0

    def test_defaults(self):
        r = VulnTestResult(
            vulnerable=False,
            vulnerability_type="XSS",
            payload="<script>",
            parameter="q",
        )
        assert r.confidence == 0.0
        assert r.severity == "info"
        assert r.evidence == []
        assert r.request == ""
        assert r.response == ""


class TestPoCGeneration:
    def test_curl_command_get(self):
        from framework.adapters.vuln_base import VulnTestAdapter
        cmd = VulnTestAdapter._build_curl_command("https://example.com/page?id=1")
        assert "curl" in cmd
        assert "example.com" in cmd

    def test_curl_command_post(self):
        from framework.adapters.vuln_base import VulnTestAdapter
        cmd = VulnTestAdapter._build_curl_command("https://example.com/api", "POST", {"key": "val"}, {"X-Custom": "test"})
        assert "curl" in cmd
        assert "-X POST" in cmd
        assert "key=val" in cmd
        assert "X-Custom" in cmd

    def test_curl_command_with_headers(self):
        from framework.adapters.vuln_base import VulnTestAdapter
        cmd = VulnTestAdapter._build_curl_command("https://example.com", "GET", None, {"User-Agent": "test", "Accept": "text/html"})
        assert "User-Agent" in cmd
        assert "Accept" in cmd
        assert "text/html" in cmd

    def test_to_dict_includes_new_fields(self):
        r = VulnTestResult(
            vulnerable=True,
            vulnerability_type="SSRF",
            payload="http://169.254.169.254/",
            parameter="url",
            curl_command="curl -s 'http://example.com'",
            raw_request="GET / HTTP/1.1",
            raw_response="HTTP/1.1 200 OK",
            duration_seconds=1.5,
        )
        d = r.to_dict()
        assert d["curl_command"] == "curl -s 'http://example.com'"
        assert d["raw_request"] == "GET / HTTP/1.1"
        assert d["raw_response"] == "HTTP/1.1 200 OK"
        assert d["duration_seconds"] == 1.5


class TestConfidenceCalibration:
    def test_calibration_empty(self):
        from framework.adapters.vuln_base import VulnTestAdapter
        a = VulnTestAdapter()
        result = a._calibrate_confidences([])
        assert result == []

    def test_calibration_single_result(self):
        from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
        a = VulnTestAdapter()
        r = VulnTestResult(vulnerable=True, vulnerability_type="SQLI", payload="'", parameter="id", confidence=0.7)
        result = a._calibrate_confidences([r])
        assert len(result) == 1
        assert result[0].confidence == 0.7  # No boost for single result

    def test_calibration_multi_technique(self):
        from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
        a = VulnTestAdapter()
        r1 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI (Error)", payload="'", parameter="id", confidence=0.7)
        r2 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI (Time)", payload="sleep(5)", parameter="id", confidence=0.7)
        result = a._calibrate_confidences([r1, r2])
        assert len(result) == 2
        assert result[0].confidence == pytest.approx(0.8)  # Boosted by 0.1 for multi-technique
        assert result[1].confidence == pytest.approx(0.8)
        # Verify calibration evidence was added
        assert any(e["type"] == "confidence_calibration" for e in result[0].evidence)

    def test_calibration_multi_payload_same_type(self):
        from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
        a = VulnTestAdapter()
        r1 = VulnTestResult(vulnerable=True, vulnerability_type="XSS", payload="<script>", parameter="q", confidence=0.7)
        r2 = VulnTestResult(vulnerable=True, vulnerability_type="XSS", payload="<img>", parameter="q", confidence=0.7)
        result = a._calibrate_confidences([r1, r2])
        assert result[0].confidence == 0.75  # Boosted by 0.05 for same-type multi-payload
        assert result[1].confidence == 0.75

    def test_calibration_caps_at_099(self):
        from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
        a = VulnTestAdapter()
        r1 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI (Error)", payload="'", parameter="id", confidence=0.95)
        r2 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI (Time)", payload="sleep(5)", parameter="id", confidence=0.95)
        result = a._calibrate_confidences([r1, r2])
        assert result[0].confidence == pytest.approx(0.99)  # Capped, not 1.05
        assert result[1].confidence == pytest.approx(0.99)

    def test_calibration_disabled(self):
        from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
        a = VulnTestAdapter()
        a.calibration_enabled = False
        r1 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI (Error)", payload="'", parameter="id", confidence=0.7)
        r2 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI (Time)", payload="sleep(5)", parameter="id", confidence=0.7)
        result = a._calibrate_confidences([r1, r2])
        assert result[0].confidence == 0.7  # No boost when disabled
        assert result[1].confidence == 0.7

    def test_calibration_different_params(self):
        from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
        a = VulnTestAdapter()
        r1 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI", payload="'", parameter="id", confidence=0.7)
        r2 = VulnTestResult(vulnerable=True, vulnerability_type="SQLI", payload="'", parameter="name", confidence=0.7)
        result = a._calibrate_confidences([r1, r2])
        # Different params are in different groups, no cross-boost
        assert result[0].confidence == 0.7
        assert result[1].confidence == 0.7


class TestSSRFAdapter:
    def test_capability_id(self):
        a = SSRFAdapter()
        assert a.capability_id == "ssrf_detection"
        assert a.tool_name == "ssrf"

    def test_validate_target(self):
        a = SSRFAdapter()
        assert a.validate_target("https://example.com/page?url=http://evil.com")
        assert not a.validate_target("not-a-url")

    def test_extract_params(self):
        a = SSRFAdapter()
        params = a._extract_params("https://example.com/fetch?url=http://example.com")
        assert "url" in params

    def test_extract_params_no_query(self):
        a = SSRFAdapter()
        params = a._extract_params("https://example.com/page")
        assert "url" in params

    def test_build_test_url(self):
        a = SSRFAdapter()
        url = a._build_test_url("https://example.com/fetch?url=http://example.com", "url", "http://169.254.169.254/")
        assert url.startswith("https://example.com/fetch?url=")

    def test_is_private_ip(self):
        assert SSRFAdapter._is_private_ip("127.0.0.1")
        assert SSRFAdapter._is_private_ip("10.0.0.1")
        assert SSRFAdapter._is_private_ip("192.168.1.1")
        assert SSRFAdapter._is_private_ip("172.16.0.1")
        assert not SSRFAdapter._is_private_ip("8.8.8.8")
        assert not SSRFAdapter._is_private_ip("1.1.1.1")
        assert not SSRFAdapter._is_private_ip("not-an-ip")

    def test_detect_cloud_provider(self):
        a = SSRFAdapter()
        assert a._detect_cloud_provider("ami-id: ami-12345") == "aws"
        assert a._detect_cloud_provider("instance-id: i-12345") == "aws"
        assert a._detect_cloud_provider("computeMetadata") == "gcp"
        assert a._detect_cloud_provider("azEnvironment: AzurePublicCloud") == "azure"
        assert a._detect_cloud_provider("random content") is None

    def test_run_invalid_target(self):
        a = SSRFAdapter()
        result = a.run("not-a-url")
        assert not result.success
        assert "Invalid target" in (result.error or "")


class TestCommandInjectionAdapter:
    def test_capability_id(self):
        a = CommandInjectionAdapter()
        assert a.capability_id == "command_injection_detection"
        assert a.tool_name == "cmdi"

    def test_validate_target(self):
        a = CommandInjectionAdapter()
        assert a.validate_target("https://example.com/page?cmd=id")
        assert not a.validate_target("not-a-url")

    def test_extract_params(self):
        a = CommandInjectionAdapter()
        params = a._extract_params("https://example.com/exec?cmd=whoami")
        assert params == {"cmd": "whoami"}

    def test_extract_params_no_query(self):
        a = CommandInjectionAdapter()
        params = a._extract_params("https://example.com/page")
        assert "cmd" in params

    def test_build_test_url(self):
        a = CommandInjectionAdapter()
        url = a._build_test_url("https://example.com/exec?cmd=id", "cmd", "; sleep 5")
        assert url.startswith("https://example.com/exec?cmd=")

    def test_run_invalid_target(self):
        a = CommandInjectionAdapter()
        result = a.run("not-a-url")
        assert not result.success
        assert "Invalid target" in (result.error or "")


class TestLFIAdapter:
    def test_capability_id(self):
        a = LFIAdapter()
        assert a.capability_id == "lfi_detection"
        assert a.tool_name == "lfi"

    def test_validate_target(self):
        a = LFIAdapter()
        assert a.validate_target("https://example.com/page?file=index.php")
        assert not a.validate_target("not-a-url")

    def test_extract_params(self):
        a = LFIAdapter()
        params = a._extract_params("https://example.com/view?file=index.php")
        assert "file" in params

    def test_extract_params_no_query(self):
        a = LFIAdapter()
        params = a._extract_params("https://example.com/read")
        assert "file" in params

    def test_build_test_url(self):
        a = LFIAdapter()
        url = a._build_test_url("https://example.com/view?file=index.php", "file", "../../../etc/passwd")
        assert url.startswith("https://example.com/view?file=")

    def test_run_invalid_target(self):
        a = LFIAdapter()
        result = a.run("not-a-url")
        assert not result.success
        assert "Invalid target" in (result.error or "")


class TestOOBDetectionAdapter:
    def test_capability_id(self):
        a = OOBDetectionAdapter()
        assert a.capability_id == "oob"
        assert a.tool_name == "oob"

    def test_validate_target(self):
        a = OOBDetectionAdapter()
        assert a.validate_target("https://example.com/page?url=http://callback-host")
        assert not a.validate_target("not-a-url")

    def test_extract_params(self):
        a = OOBDetectionAdapter()
        params = a._extract_params("https://example.com/fetch?url=http://example.com")
        assert params == {"url": "http://example.com"}

    def test_extract_params_no_query(self):
        a = OOBDetectionAdapter()
        params = a._extract_params("https://example.com/page")
        assert "url" in params

    def test_callback_url(self):
        a = OOBDetectionAdapter(callback_host="oob.example.com")
        assert "oob.example.com" in a.callback_url

    def test_build_test_url(self):
        a = OOBDetectionAdapter()
        url = a._build_test_url("https://example.com/fetch?url=http://example.com", "url", "http://oob.example.com/test")
        assert url.startswith("https://example.com/fetch?url=")

    def test_run_invalid_target(self):
        a = OOBDetectionAdapter()
        result = a.run("not-a-url")
        assert not result.success
        assert "Invalid target" in (result.error or "")
