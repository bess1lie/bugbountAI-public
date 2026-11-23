from __future__ import annotations

import pytest
from framework.intelligence.models import RankedHypothesis
from framework.intelligence.duplicate_detector import DuplicateDetector

def test_duplicate_detector_exact_match():
    detector = DuplicateDetector()
    h1 = RankedHypothesis(
        hypothesis_id="h1",
        title="SQL Injection",
        description="D1",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E1",
        target_url="http://example.com/api/user",
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    h2 = RankedHypothesis(
        hypothesis_id="h2",
        title="SQL Injection",
        description="D2",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E2",
        target_url="http://example.com/api/user/", # Trailing slash
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    
    results = detector.detect([h1, h2])
    
    # h2 should be a duplicate of h1
    assert results[1].duplicate_of == "h1"
    assert results[1].duplicate_confidence == pytest.approx(1.0)

def test_duplicate_detector_partial_match():
    detector = DuplicateDetector()
    h1 = RankedHypothesis(
        hypothesis_id="h1",
        title="SQL Injection",
        description="D1",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E1",
        target_url="http://example.com/api/user",
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    h2 = RankedHypothesis(
        hypothesis_id="h2",
        title="SQL Injection", # Match
        description="D2",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E2",
        target_url="http://example.com/api/user", # Match
        target_params=["name"], # Diff
        detected_technologies=["mysql"] # Diff
    )
    
    results = detector.detect([h1, h2])
    
    # Type match (0.4) + URL match (0.3) = 0.7
    # Params (0) + Tech (0) = 0
    # Total = 0.7
    assert results[1].duplicate_of == "h1"
    assert results[1].duplicate_confidence == pytest.approx(0.7)

def test_duplicate_detector_diff_types():
    detector = DuplicateDetector()
    h1 = RankedHypothesis(
        hypothesis_id="h1",
        title="SQL Injection",
        description="D1",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E1",
        target_url="http://example.com/api/user",
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    h2 = RankedHypothesis(
        hypothesis_id="h2",
        title="XSS",
        description="D2",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E2",
        target_url="http://example.com/api/user",
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    
    results = detector.detect([h1, h2])
    
    # Type match: 0, URL match: 0.3, Params match: 0.2, Tech match: 0.1 = 0.6
    assert results[1].duplicate_confidence == pytest.approx(0.6)

def test_duplicate_detector_empty_list():
    detector = DuplicateDetector()
    assert detector.detect([]) == []

def test_duplicate_detector_synonyms():
    detector = DuplicateDetector()
    h1 = RankedHypothesis(
        hypothesis_id="h1",
        title="SQL Injection",
        description="D1",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E1",
        target_url="http://example.com/api/user",
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    h2 = RankedHypothesis(
        hypothesis_id="h2",
        title="SQL Injection (Blind Time-based)",
        description="D2",
        confidence=0.8,
        priority=8.0,
        impact=0.8,
        exploitability=0.5,
        business_risk="HIGH",
        evidence_count=1,
        technology_count=1,
        ai_confidence=1.0,
        final_score=0.7,
        explanation="E2",
        target_url="http://example.com/api/user",
        target_params=["id"],
        detected_technologies=["postgresql"]
    )
    
    results = detector.detect([h1, h2])
    assert results[1].duplicate_confidence == pytest.approx(1.0)
