from __future__ import annotations
import pytest


from framework.attack_graph import AttackGraph
from framework.core.llm_client import MockProvider
from framework.hypothesis import HypothesisGenerator, Hypothesis


@pytest.mark.asyncio
async def test_empty_graph_no_hypotheses():
    g = AttackGraph()
    gen = HypothesisGenerator()
    hs = await gen.from_graph(g, "example.com")
    assert isinstance(hs, list)


@pytest.mark.asyncio
async def test_exposed_admin_pattern():
    g = AttackGraph()
    g.add_node("url:https://example.com/admin", "https://example.com/admin", "url",
               title="Admin Panel", status_code=200)
    g.add_node("domain:example.com", "example.com", "domain")

    gen = HypothesisGenerator()
    hs = await gen.from_graph(g, "example.com")
    admin_hs = [h for h in hs if h.pattern_name == "exposed_dashboard_admin"]
    assert len(admin_hs) >= 1
    assert admin_hs[0].confidence > 0


def test_hypothesis_to_dict():
    h = Hypothesis(
        vulnerability_type="XSS",
        target="example.com",
        confidence=0.75,
        evidence=["https://example.com/search?q=test"],
        remediation="Sanitize input",
        pattern_name="reflected_xss",
    )
    d = h.to_dict()
    assert d["vulnerability_type"] == "XSS"
    assert d["confidence"] == 0.75
    assert d["pattern_name"] == "reflected_xss"


@pytest.mark.asyncio
async def test_to_report():
    g = AttackGraph()
    g.add_node("url:https://example.com/login", "https://example.com/login", "url", title="Login Page")
    gen = HypothesisGenerator()
    hs = await gen.from_graph(g, "example.com")
    report = gen.to_report(hs, "example.com")
    assert "Hypothesis Report" in report
    assert "example.com" in report


@pytest.mark.asyncio
async def test_llm_hypotheses_skipped_with_mock():
    gen = HypothesisGenerator(llm_client=MockProvider())
    g = AttackGraph()
    hs = await gen.from_graph(g, "example.com")
    llm_hs = [h for h in hs if h.pattern_name == "llm_generated"]
    assert len(llm_hs) == 0


@pytest.mark.asyncio
async def test_evaluate_pattern_no_match():
    g = AttackGraph()
    g.add_node("url:https://example.com/", "https://example.com/", "url", title="Welcome")
    gen = HypothesisGenerator(llm_client=MockProvider())
    hs = await gen.from_graph(g, "example.com")
    missing_headers = [h for h in hs if h.pattern_name == "exposed_dashboard_admin"]
    assert len(missing_headers) == 0 or missing_headers[0].confidence < 0.3


# ── Confidence transparency tests ──

def test_hypothesis_to_dict_includes_transparency_fields():
    h = Hypothesis(
        vulnerability_type="SQLi", target="example.com", confidence=0.85,
        evidence=[], remediation="fix", pattern_name="sqli",
        score=0.31, default_conf=0.85, confidence_source="pattern_floor",
    )
    d = h.to_dict()
    assert d["score"] == 0.31
    assert d["default_conf"] == 0.85
    assert d["confidence_source"] == "pattern_floor"


def test_pattern_floor_source_when_default_dominates():
    """score=0.35 just above threshold, default_conf=0.85 → pattern_floor."""
    h = Hypothesis(
        vulnerability_type="SQLi", target="example.com",
        confidence=0.85,
        evidence=[{"text": "potential sqli", "source": "llm"}],
        remediation="fix", pattern_name="test",
        score=0.35, default_conf=0.85, confidence_source="pattern_floor",
    )
    assert h.confidence_source == "pattern_floor"
    assert h.score < h.default_conf
    assert h.confidence == h.default_conf
    assert abs(h.score - 0.35) < 0.01


def test_evidence_score_source_when_score_dominates():
    h = Hypothesis(
        vulnerability_type="SQLi", target="example.com", confidence=0.95,
        evidence=[{"text": "found 3 injection points", "source": "http"}],
        remediation="fix", pattern_name="sqli",
        score=0.95, default_conf=0.85, confidence_source="evidence_score",
    )
    assert h.confidence_source == "evidence_score"
    assert h.score > h.default_conf
    assert h.confidence == h.score


def test_llm_hypothesis_default_source():
    h = Hypothesis(
        vulnerability_type="LLM", target="example.com", confidence=0.1,
        evidence=[], remediation="", pattern_name="llm_generated",
        score=0.0, default_conf=0.1, confidence_source="llm",
    )
    assert h.confidence_source == "llm"


def test_hardcoded_gql_source():
    h = Hypothesis(
        vulnerability_type="GraphQL Introspection", target="example.com/graphql",
        confidence=0.9, evidence=[], remediation="",
        pattern_name="graphql_introspection_exposed",
        score=0.9, default_conf=0.9, confidence_source="hardcoded",
    )
    assert h.confidence_source == "hardcoded"


@pytest.mark.asyncio
async def test_report_includes_transparency():
    g = AttackGraph()
    g.add_node("url:https://example.com/login", "https://example.com/login", "url", title="Login Page")
    gen = HypothesisGenerator()
    hs = await gen.from_graph(g, "example.com")
    report = gen.to_report(hs, "example.com")
    assert "Score:" in report
    assert "Source:" in report


def test_hypothesis_confidence_source_default():
    h = Hypothesis(
        vulnerability_type="SQLi", target="example.com", confidence=0.9,
    )
    assert h.confidence_source == "unknown"
    d = h.to_dict()
    assert d["confidence_source"] == "unknown"
