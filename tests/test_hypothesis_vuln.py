from __future__ import annotations
import pytest

from framework.attack_graph import AttackGraph
from framework.hypothesis import HYPOTHESIS_PATTERNS, HypothesisGenerator


class TestHypothesisPatterns:
    def test_pattern_count(self):
        assert len(HYPOTHESIS_PATTERNS) >= 15

    def test_sqli_pattern_exists(self):
        names = [p["name"] for p in HYPOTHESIS_PATTERNS]
        assert any("sqli" in n for n in names)

    def test_xss_pattern_exists(self):
        names = [p["name"] for p in HYPOTHESIS_PATTERNS]
        assert any("xss" in n for n in names)

    def test_ssti_pattern_exists(self):
        names = [p["name"] for p in HYPOTHESIS_PATTERNS]
        assert any("ssti" in n for n in names)

    def test_open_redirect_pattern_exists(self):
        names = [p["name"] for p in HYPOTHESIS_PATTERNS]
        assert any("open_redirect" in n for n in names)

    def test_cors_pattern_exists(self):
        names = [p["name"] for p in HYPOTHESIS_PATTERNS]
        assert any("cors" in n for n in names)

    def test_all_patterns_have_required_fields(self):
        required = {"name", "description", "indicators", "vulnerability_type", "remediation"}
        for p in HYPOTHESIS_PATTERNS:
            for field in required:
                assert field in p, f"Pattern {p.get('name')} missing field: {field}"

    def test_all_patterns_have_cwe_owasp(self):
        for p in HYPOTHESIS_PATTERNS:
            assert "cwe" in p, f"Pattern {p['name']} missing CWE"
            assert "owasp" in p, f"Pattern {p['name']} missing OWASP"
            assert "severity" in p, f"Pattern {p['name']} missing severity"


class TestHypothesisGeneratorVuln:
    def test_feed_vuln_results(self):
        hg = HypothesisGenerator()
        assert hasattr(hg, "feed_vuln_results")
        hg.feed_vuln_results([
            {"vulnerability_type": "SQL Injection", "parameter": "id", "payload": "' OR 1=1 --"},
        ])
        assert len(hg._vuln_test_results) == 1

    @pytest.mark.asyncio
    async def test_vuln_results_increase_confidence(self):
        hg = HypothesisGenerator()
        hg.feed_vuln_results([
            {"vulnerability_type": "SQL Injection (Error-based)", "parameter": "id", "payload": "'test"},
        ])
        graph = AttackGraph()
        graph.add_node("url:https://example.com/page?id=1", "https://example.com/page?id=1", "url",
                       status_code=200, title="Test Page")
        hyps = await hg.from_graph(graph, "example.com")
        sqli_hyps = [h for h in hyps if "SQL" in h.vulnerability_type]
        assert len(sqli_hyps) >= 1

    def test_pattern_confidence_default(self):
        for p in HYPOTHESIS_PATTERNS:
            assert "confidence_default" in p
            assert isinstance(p["confidence_default"], (int, float))

    def test_vuln_test_result_indicator(self):
        sqli_pattern = next(p for p in HYPOTHESIS_PATTERNS if p["name"] == "sqli_error_based")
        has_vuln_indicator = any(
            ind["type"] == "vuln_test_result" for ind in sqli_pattern["indicators"]
        )
        assert has_vuln_indicator, "SQLi pattern should have vuln_test_result indicator"
