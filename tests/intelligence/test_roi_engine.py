from __future__ import annotations

from framework.intelligence.models import RankedHypothesis
from framework.intelligence.roi_engine import ROIEngine

def test_roi_engine_basic_calculation():
    engine = ROIEngine()
    hyp = RankedHypothesis(
        hypothesis_id="h1",
        title="SQL Injection",
        description="Possible SQLi in login",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=2,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="Detected pattern"
    )
    roi = engine.calculate_roi(hyp)
    # High: 2000 * 0.8 * (1 + 0.5) * 1.2 = 2000 * 0.8 * 1.5 * 1.2 = 2880.0
    assert roi == 2880.0

def test_roi_engine_exploitability_bonus():
    engine = ROIEngine()
    hyp_easy = RankedHypothesis(
        hypothesis_id="h1",
        title="XSS",
        description="Trivial reflection",
        confidence=0.8,
        priority=5.0,
        impact=0.5,
        exploitability=0.5,
        business_risk="MEDIUM",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.5,
        explanation="Public exploit available"
    )
    # Medium: 500 * 0.8 * (1 + (0.5+0.2)) * 1.0 = 400 * 1.7 * 1.0 = 680.0
    assert engine.calculate_roi(hyp_easy) == 680.0

def test_roi_engine_exploitability_penalty():
    engine = ROIEngine()
    hyp_hard = RankedHypothesis(
        hypothesis_id="h1",
        title="LFI",
        description="Complex path",
        confidence=0.8,
        priority=5.0,
        impact=0.5,
        exploitability=0.5,
        business_risk="MEDIUM",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.5,
        explanation="Auth required and blind"
    )
    # Medium: 500 * 0.8 * (1 + (0.5-0.2)) * 1.0 = 400 * 1.3 * 1.0 = 520.0
    assert engine.calculate_roi(hyp_hard) == 520.0

def test_roi_engine_default_values():
    engine = ROIEngine()
    hyp = RankedHypothesis(
        hypothesis_id="h1",
        title="Unknown",
        description="Unknown",
        confidence=0.5,
        priority=1.0,
        impact=0.1,
        exploitability=0.1,
        business_risk="UNKNOWN",
        evidence_count=0,
        technology_count=0,
        ai_confidence=0.5,
        final_score=0.1,
        explanation=""
    )
    # Default to Medium: 500 * 0.5 * (1 + 0.5) * 1.0 = 250 * 1.5 = 375.0
    assert engine.calculate_roi(hyp) == 375.0

def test_roi_engine_process_list():
    engine = ROIEngine()
    h1 = RankedHypothesis("h1", "T1", "D1", 0.9, 9.0, 0.9, 0.5, "CRITICAL", 1, 1, 1.0, 0.9, "E1")
    h2 = RankedHypothesis("h2", "T2", "D2", 0.1, 1.0, 0.1, 0.5, "LOW", 0, 0, 1.0, 0.1, "E2")
    
    results = engine.process_hypotheses([h1, h2])
    assert results[0].roi_score > results[1].roi_score
    assert results[1].roi_score >= 0

def test_roi_engine_non_negative():
    engine = ROIEngine()
    # Extremely low values
    hyp = RankedHypothesis("h1", "T1", "D1", 0.0, 0.0, 0.0, 0.0, "LOW", 0, 0, 1.0, 0.0, "Very hard auth required")
    assert engine.calculate_roi(hyp) >= 0.0
