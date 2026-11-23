from unittest.mock import MagicMock
import pytest

from framework.validator import AutonomousValidator, ValidationResult, PoCGenerator


@pytest.fixture
def validator():
    return AutonomousValidator()


@pytest.fixture
def mock_finding():
    finding = MagicMock()
    finding.target = "https://example.com/search"
    finding.vulnerability_type = "xss"
    finding.hypothesis_id = "hyp_001"
    finding.confidence = 0.85
    finding.evidence = [
        {
            "url": "https://example.com/search",
            "method": "GET",
            "payload": "<script>alert(1)</script>",
            "param": "q",
            "headers": {"User-Agent": "test"},
        }
    ]
    return finding


@pytest.fixture
def mock_adapter():
    adapter = MagicMock()
    adapter.tool_name = "xss"
    run_result = MagicMock()
    run_result.success = True
    run_result.data = [
        {
            "vulnerability_type": "xss",
            "payload": "<script>alert(1)</script>",
            "confidence": 0.9,
            "status_code": 200,
            "parameter": "q",
        }
    ]
    run_result.error = None
    adapter.run.return_value = run_result
    return adapter


class TestPoCGenerator:
    def test_generate_curl_get(self):
        poc = PoCGenerator()
        curl = poc.generate_curl("https://example.com/api")
        assert "curl -X GET" in curl
        assert "https://example.com/api" in curl

    def test_generate_curl_with_headers(self):
        poc = PoCGenerator()
        curl = poc.generate_curl(
            "https://example.com/api",
            method="POST",
            headers={"Content-Type": "application/json"},
            body='{"key": "value"}',
        )
        assert "curl -X POST" in curl
        assert "Content-Type: application/json" in curl
        assert "-d" in curl

    def test_generate_curl_with_params(self):
        poc = PoCGenerator()
        curl = poc.generate_curl(
            "https://example.com/search",
            params={"q": "test", "page": "1"},
        )
        assert "q=test" in curl
        assert "page=1" in curl

    def test_generate_poc_html_xss(self):
        poc = PoCGenerator()
        html = poc.generate_poc_html("xss", "https://example.com", "<script>alert(1)</script>")
        assert "PoC: XSS" in html
        assert "<script>" in html

    def test_generate_poc_html_open_redirect(self):
        poc = PoCGenerator()
        html = poc.generate_poc_html("open_redirect", "https://example.com", "https://evil.com")
        assert "PoC: Open Redirect" in html

    def test_generate_poc_html_unknown(self):
        poc = PoCGenerator()
        html = poc.generate_poc_html("sqli", "https://example.com", "' OR '1'='1")
        assert "PoC: sqli" in html

    def test_generate_poc_url(self):
        poc = PoCGenerator()
        url = poc.generate_poc_url("https://example.com", "xss", "<script>", param="q")
        assert url.startswith("https://example.com")
        assert "q=" in url


class TestAutonomousValidator:
    def test_validate_finding_confirmed(self, validator, mock_finding):
        result = validator.validate_finding(mock_finding)
        assert result.confirmed is True
        assert result.vulnerability_type == "xss"
        assert result.target == "https://example.com/search"
        assert result.poc_curl != ""

    def test_validate_finding_no_evidence(self, validator):
        finding = MagicMock()
        finding.target = "https://example.com"
        finding.vulnerability_type = "sqli"
        finding.hypothesis_id = "hyp_002"
        finding.confidence = 0.5
        finding.evidence = []

        result = validator.validate_finding(finding)
        assert result.confirmed is False
        assert result.poc_curl == ""

    def test_validate_batch(self, validator, mock_finding):
        results = validator.validate_batch([mock_finding, mock_finding])
        assert len(results) == 2
        assert all(r.confirmed for r in results)

    def test_validate_with_adapter_success(self, validator, mock_adapter):
        result = validator.validate_with_adapter(mock_adapter, "https://example.com", "hyp_003")
        assert result.confirmed is True
        assert result.vulnerability_type == "xss"
        assert result.duration_ms >= 0

    def test_validate_with_adapter_no_findings(self, validator):
        adapter = MagicMock()
        adapter.tool_name = "sqli"
        run_result = MagicMock()
        run_result.success = True
        run_result.data = []
        run_result.error = None
        adapter.run.return_value = run_result

        result = validator.validate_with_adapter(adapter, "https://example.com", "hyp_004")
        assert result.confirmed is False

    def test_validate_with_adapter_error(self, validator):
        adapter = MagicMock()
        adapter.tool_name = "sqli"
        adapter.run.side_effect = Exception("Connection error")

        result = validator.validate_with_adapter(adapter, "https://example.com", "hyp_005")
        assert result.confirmed is False
        assert "Connection error" in result.error

    def test_get_statistics_empty(self, validator):
        stats = validator.get_statistics()
        assert stats["total_validations"] == 0
        assert stats["confirmation_rate"] == 0.0

    def test_get_statistics_after_validation(self, validator, mock_finding):
        validator.validate_finding(mock_finding)
        stats = validator.get_statistics()
        assert stats["total_validations"] == 1
        assert stats["confirmed"] == 1

    def test_clear_history(self, validator, mock_finding):
        validator.validate_finding(mock_finding)
        assert len(validator.get_history()) == 1
        validator.clear_history()
        assert len(validator.get_history()) == 0

    def test_get_history(self, validator, mock_finding):
        validator.validate_finding(mock_finding)
        history = validator.get_history()
        assert len(history) == 1
        assert history[0].hypothesis_id == "hyp_001"

    def test_validation_result_roundtrip(self):
        original = ValidationResult(
            hypothesis_id="hyp_001",
            vulnerability_type="xss",
            target="https://example.com",
            confirmed=True,
            confidence=0.9,
            poc_curl="curl -X GET 'https://example.com'",
            evidence=[{"type": "reflection"}],
            request="GET / HTTP/1.1",
            response="HTTP/1.1 200 OK",
            status_code=200,
            duration_ms=150.0,
            payload_used="<script>alert(1)</script>",
            parameter_used="q",
        )
        data = original.to_dict()
        restored = ValidationResult.from_dict(data)
        assert restored.hypothesis_id == original.hypothesis_id
        assert restored.confirmed == original.confirmed
        assert restored.confidence == original.confidence
        assert restored.poc_curl == original.poc_curl

    def test_validation_result_from_dict_defaults(self):
        result = ValidationResult.from_dict({"hypothesis_id": "test"})
        assert result.hypothesis_id == "test"
        assert result.confirmed is False
        assert result.confidence == 0.0

    def test_poc_generator_curl_special_chars(self):
        poc = PoCGenerator()
        curl = poc.generate_curl(
            "https://example.com",
            params={"q": "test value&special=char"},
        )
        assert "q=test value" in curl or "q=test" in curl
        assert "special=char" in curl

    def test_generate_poc_url_special_chars(self):
        poc = PoCGenerator()
        url = poc.generate_poc_url("https://example.com", "xss", "<script>alert('xss')</script>")
        assert "%3Cscript%3E" in url

    def test_validate_finding_partial_evidence(self, validator):
        finding = MagicMock()
        finding.target = "https://example.com"
        finding.vulnerability_type = "sqli"
        finding.hypothesis_id = "hyp_006"
        finding.confidence = 0.6
        finding.evidence = [{"type": "timing", "delay": 3.0}]

        result = validator.validate_finding(finding)
        assert result.confirmed is True
        assert result.poc_curl != ""
