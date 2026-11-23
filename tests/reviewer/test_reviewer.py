from __future__ import annotations

import pytest

from framework.intelligence.models import EnhancedHypothesis, Evidence, EvidenceType
from framework.reviewer import (
    BusinessImpactEstimator,
    ConfidenceEstimator,
    EvidenceCompletenessEstimator,
    ExploitabilityEstimator,
    HypothesisChallenger,
    ReproducibilityEstimator,
    ReviewDecision,
    Reviewer,
    SeverityEstimator,
)


@pytest.fixture
def sample_hypothesis():
    return EnhancedHypothesis(
        hypothesis_id="hyp1",
        vulnerability_type="Cross-Site Scripting",
        target="https://example.com",
        confidence=0.7,
        evidence=[
            Evidence(
                evidence_id="ev1",
                evidence_type=EvidenceType.HTTP_RESPONSE,
                content="<script>alert(1)</script>",
                source="https://example.com/page",
                confidence=0.9,
            ),
            Evidence(
                evidence_id="ev2",
                evidence_type=EvidenceType.HTTP_REQUEST,
                content="GET /page?q=<script>",
                source="https://example.com",
                confidence=0.8,
            ),
        ],
        cwe_ids=["CWE-79"],
        owasp_ids=["A03:2021"],
        business_impact=0.6,
        exploitability=0.7,
        reproducibility=0.8,
    )


@pytest.fixture
def reviewer():
    Reviewer.reset_instance()
    reviewer = Reviewer.get_instance()
    yield reviewer
    Reviewer.reset_instance()


class TestHypothesisChallenger:
    def test_challenge_good_hypothesis(self, sample_hypothesis: EnhancedHypothesis) -> None:
        challenger = HypothesisChallenger()
        contradictions, missing = challenger.challenge(sample_hypothesis)
        assert len(contradictions) == 0

    def test_challenge_weak_hypothesis(self) -> None:
        weak_hypothesis = EnhancedHypothesis(
            hypothesis_id="weak",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.2,
            evidence=[],
        )
        challenger = HypothesisChallenger()
        contradictions, missing = challenger.challenge(weak_hypothesis)
        assert len(contradictions) > 0
        assert len(missing) > 0


class TestConfidenceEstimator:
    def test_estimate_high_confidence(self, sample_hypothesis: EnhancedHypothesis) -> None:
        estimator = ConfidenceEstimator()
        score = estimator.estimate(sample_hypothesis)
        assert 0.0 <= score <= 1.0
        assert score > 0.5

    def test_estimate_low_confidence(self) -> None:
        weak_hypothesis = EnhancedHypothesis(
            hypothesis_id="weak",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.2,
            evidence=[],
        )
        estimator = ConfidenceEstimator()
        score = estimator.estimate(weak_hypothesis)
        assert score < 0.5


class TestSeverityEstimator:
    def test_estimate_high_severity(self, sample_hypothesis: EnhancedHypothesis) -> None:
        estimator = SeverityEstimator()
        score = estimator.estimate(sample_hypothesis)
        assert 0.0 <= score <= 1.0

    def test_estimate_critical_vulnerability(self) -> None:
        critical_hypothesis = EnhancedHypothesis(
            hypothesis_id="critical",
            vulnerability_type="SQL Injection",
            target="https://example.com",
            confidence=0.9,
            business_impact=0.9,
        )
        estimator = SeverityEstimator()
        score = estimator.estimate(critical_hypothesis)
        assert score > 0.7


class TestExploitabilityEstimator:
    def test_estimate(self, sample_hypothesis: EnhancedHypothesis) -> None:
        estimator = ExploitabilityEstimator()
        score = estimator.estimate(sample_hypothesis)
        assert 0.0 <= score <= 1.0


class TestReproducibilityEstimator:
    def test_estimate(self, sample_hypothesis: EnhancedHypothesis) -> None:
        estimator = ReproducibilityEstimator()
        score = estimator.estimate(sample_hypothesis)
        assert 0.0 <= score <= 1.0


class TestBusinessImpactEstimator:
    def test_estimate(self, sample_hypothesis: EnhancedHypothesis) -> None:
        estimator = BusinessImpactEstimator()
        score = estimator.estimate(sample_hypothesis)
        assert 0.0 <= score <= 1.0


class TestEvidenceCompletenessEstimator:
    def test_estimate_complete(self, sample_hypothesis: EnhancedHypothesis) -> None:
        estimator = EvidenceCompletenessEstimator()
        score = estimator.estimate(sample_hypothesis)
        assert 0.0 <= score <= 1.0
        assert score > 0.5

    def test_estimate_incomplete(self) -> None:
        incomplete_hypothesis = EnhancedHypothesis(
            hypothesis_id="incomplete",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.5,
            evidence=[],
        )
        estimator = EvidenceCompletenessEstimator()
        score = estimator.estimate(incomplete_hypothesis)
        assert score == 0.0


class TestReviewer:
    def test_review_good_hypothesis(self, reviewer: Reviewer, sample_hypothesis: EnhancedHypothesis) -> None:
        result = reviewer.review(sample_hypothesis)
        assert result.decision in {ReviewDecision.APPROVED, ReviewDecision.NEEDS_REVISION}
        assert result.assessment.overall_score > 0.5

    def test_review_weak_hypothesis(self, reviewer: Reviewer) -> None:
        weak_hypothesis = EnhancedHypothesis(
            hypothesis_id="weak",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.2,
            evidence=[],
        )
        result = reviewer.review(weak_hypothesis)
        assert result.decision in {ReviewDecision.REJECTED, ReviewDecision.NEEDS_MORE_EVIDENCE}

    def test_get_review(self, reviewer: Reviewer, sample_hypothesis: EnhancedHypothesis) -> None:
        reviewer.review(sample_hypothesis)
        retrieved = reviewer.get_review("hyp1")
        assert retrieved is not None
        assert retrieved.hypothesis_id == "hyp1"

    def test_get_all_reviews(self, reviewer: Reviewer, sample_hypothesis: EnhancedHypothesis) -> None:
        reviewer.review(sample_hypothesis)
        reviews = reviewer.get_all_reviews()
        assert len(reviews) == 1

    def test_get_statistics(self, reviewer: Reviewer, sample_hypothesis: EnhancedHypothesis) -> None:
        reviewer.review(sample_hypothesis)
        stats = reviewer.get_statistics()
        assert stats["total_reviews"] == 1
        assert "approved" in stats
        assert "rejected" in stats

    def test_review_generates_recommendations(self, reviewer: Reviewer) -> None:
        hypothesis = EnhancedHypothesis(
            hypothesis_id="needs_improvement",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.5,
            evidence=[
                Evidence(
                    evidence_id="ev1",
                    evidence_type=EvidenceType.HTTP_RESPONSE,
                    content="test",
                    source="src",
                )
            ],
        )
        result = reviewer.review(hypothesis)
        assert len(result.recommendations) > 0
