from __future__ import annotations

import logging
from typing import Any

from framework.intelligence.models import EnhancedHypothesis, EvidenceType
from framework.reviewer.models import (
    ReviewAssessment,
    ReviewDecision,
    ReviewFinding,
    ReviewResult,
    ReviewSeverity,
)

logger = logging.getLogger(__name__)


class HypothesisChallenger:
    def challenge(self, hypothesis: EnhancedHypothesis) -> tuple[list[str], list[str]]:
        contradictions: list[str] = []
        missing_evidence: list[str] = []

        if hypothesis.confidence < 0.3:
            contradictions.append(f"Low confidence score: {hypothesis.confidence:.2f}")

        if len(hypothesis.evidence) == 0:
            missing_evidence.append("No evidence provided")
        elif len(hypothesis.evidence) < 3:
            missing_evidence.append(f"Insufficient evidence: only {len(hypothesis.evidence)} pieces")

        high_quality_evidence = [
            e for e in hypothesis.evidence
            if e.evidence_type in {EvidenceType.HTTP_RESPONSE, EvidenceType.SCREENSHOT, EvidenceType.MANUAL}
        ]
        if not high_quality_evidence:
            missing_evidence.append("No high-quality evidence (HTTP responses, screenshots, or manual verification)")

        if not hypothesis.cwe_ids:
            missing_evidence.append("No CWE mapping provided")

        if not hypothesis.owasp_ids:
            missing_evidence.append("No OWASP mapping provided")

        if hypothesis.reproducibility < 0.5:
            contradictions.append(f"Low reproducibility: {hypothesis.reproducibility:.2f}")

        if hypothesis.exploitability < 0.3:
            contradictions.append(f"Low exploitability: {hypothesis.exploitability:.2f}")

        return contradictions, missing_evidence


class ConfidenceEstimator:
    def estimate(self, hypothesis: EnhancedHypothesis) -> float:
        base_confidence = hypothesis.confidence

        evidence_factor = min(len(hypothesis.evidence) / 5.0, 1.0)

        high_quality_count = sum(
            1 for e in hypothesis.evidence
            if e.evidence_type in {EvidenceType.HTTP_RESPONSE, EvidenceType.SCREENSHOT, EvidenceType.MANUAL}
        )
        quality_factor = min(high_quality_count / 3.0, 1.0)

        mapping_factor = 1.0
        if not hypothesis.cwe_ids:
            mapping_factor *= 0.8
        if not hypothesis.owasp_ids:
            mapping_factor *= 0.9

        estimated = (
            base_confidence * 0.4
            + evidence_factor * 0.3
            + quality_factor * 0.2
            + mapping_factor * 0.1
        )

        return min(max(estimated, 0.0), 1.0)


class SeverityEstimator:
    def estimate(self, hypothesis: EnhancedHypothesis) -> float:
        vulnerability_severity = {
            "SQL Injection": 1.0,
            "Remote Code Execution": 1.0,
            "Authentication Bypass": 0.9,
            "Authorization Bypass": 0.8,
            "Cross-Site Scripting": 0.7,
            "IDOR": 0.7,
            "CSRF": 0.6,
            "Information Disclosure": 0.4,
            "Open Redirect": 0.3,
            "Missing Security Headers": 0.2,
        }

        base_severity = vulnerability_severity.get(hypothesis.vulnerability_type, 0.5)

        impact_factor = hypothesis.business_impact

        evidence_strength = min(len(hypothesis.evidence) / 5.0, 1.0)

        severity = (
            base_severity * 0.5
            + impact_factor * 0.3
            + evidence_strength * 0.2
        )

        return min(max(severity, 0.0), 1.0)


class ExploitabilityEstimator:
    def estimate(self, hypothesis: EnhancedHypothesis) -> float:
        base_exploitability = hypothesis.exploitability

        evidence_factor = min(len(hypothesis.evidence) / 5.0, 1.0)

        repro_factor = hypothesis.reproducibility

        exploitability = (
            base_exploitability * 0.5
            + evidence_factor * 0.3
            + repro_factor * 0.2
        )

        return min(max(exploitability, 0.0), 1.0)


class ReproducibilityEstimator:
    def estimate(self, hypothesis: EnhancedHypothesis) -> float:
        base_reproducibility = hypothesis.reproducibility

        reproducible_evidence = [
            e for e in hypothesis.evidence
            if e.evidence_type in {
                EvidenceType.HTTP_RESPONSE,
                EvidenceType.HTTP_REQUEST,
                EvidenceType.PARAMETER,
                EvidenceType.BODY,
            }
        ]

        evidence_factor = min(len(reproducible_evidence) / 3.0, 1.0)

        has_steps = bool(hypothesis.metadata.get("reproduction_steps"))
        steps_factor = 1.0 if has_steps else 0.5

        reproducibility = (
            base_reproducibility * 0.4
            + evidence_factor * 0.4
            + steps_factor * 0.2
        )

        return min(max(reproducibility, 0.0), 1.0)


class BusinessImpactEstimator:
    def estimate(self, hypothesis: EnhancedHypothesis) -> float:
        base_impact = hypothesis.business_impact

        target_lower = hypothesis.target.lower()
        if any(kw in target_lower for kw in ["admin", "dashboard", "panel"]):
            target_factor = 0.9
        elif any(kw in target_lower for kw in ["api", "graphql"]):
            target_factor = 0.7
        elif any(kw in target_lower for kw in ["login", "auth"]):
            target_factor = 0.8
        else:
            target_factor = 0.5

        severity_factor = hypothesis.confidence

        impact = (
            base_impact * 0.5
            + target_factor * 0.3
            + severity_factor * 0.2
        )

        return min(max(impact, 0.0), 1.0)


class EvidenceCompletenessEstimator:
    def estimate(self, hypothesis: EnhancedHypothesis) -> float:
        if not hypothesis.evidence:
            return 0.0

        required_evidence_types = {
            EvidenceType.HTTP_RESPONSE,
            EvidenceType.HTTP_REQUEST,
            EvidenceType.SCREENSHOT,
        }

        present_types = {e.evidence_type for e in hypothesis.evidence}
        coverage = len(present_types & required_evidence_types) / len(required_evidence_types)

        quantity_factor = min(len(hypothesis.evidence) / 5.0, 1.0)

        quality_factor = sum(
            e.confidence for e in hypothesis.evidence
        ) / len(hypothesis.evidence)

        completeness = (
            coverage * 0.4
            + quantity_factor * 0.3
            + quality_factor * 0.3
        )

        return min(max(completeness, 0.0), 1.0)


class Reviewer:
    _instance: Reviewer | None = None

    def __init__(self, notification_manager: Any = None):
        self._challenger = HypothesisChallenger()
        self._confidence_estimator = ConfidenceEstimator()
        self._severity_estimator = SeverityEstimator()
        self._exploitability_estimator = ExploitabilityEstimator()
        self._reproducibility_estimator = ReproducibilityEstimator()
        self._business_impact_estimator = BusinessImpactEstimator()
        self._evidence_completeness_estimator = EvidenceCompletenessEstimator()

        self._reviews: dict[str, ReviewResult] = {}
        self._notification_manager = notification_manager

        if Reviewer._instance is None:
            Reviewer._instance = self

    @classmethod
    def get_instance(cls) -> Reviewer:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def review(self, hypothesis: EnhancedHypothesis) -> ReviewResult:
        contradictions, missing_evidence = self._challenger.challenge(hypothesis)

        assessment = ReviewAssessment(
            confidence_score=self._confidence_estimator.estimate(hypothesis),
            severity_score=self._severity_estimator.estimate(hypothesis),
            exploitability_score=self._exploitability_estimator.estimate(hypothesis),
            reproducibility_score=self._reproducibility_estimator.estimate(hypothesis),
            business_impact_score=self._business_impact_estimator.estimate(hypothesis),
            evidence_completeness_score=self._evidence_completeness_estimator.estimate(hypothesis),
            overall_score=0.0,
        )

        assessment.overall_score = self._calculate_overall_score(assessment)

        findings = self._generate_findings(hypothesis, contradictions, missing_evidence)

        decision = self._make_decision(assessment, contradictions, missing_evidence)

        recommendations = self._generate_recommendations(hypothesis, assessment, missing_evidence)

        result = ReviewResult(
            hypothesis_id=hypothesis.hypothesis_id,
            decision=decision,
            assessment=assessment,
            findings=findings,
            contradictions=contradictions,
            missing_evidence=missing_evidence,
            recommendations=recommendations,
        )

        self._reviews[hypothesis.hypothesis_id] = result

        if self._notification_manager:
            if decision == ReviewDecision.APPROVED:
                self._notification_manager.notify_review_approved(
                    finding_id=hypothesis.hypothesis_id,
                    finding_type=hypothesis.vulnerability_type,
                    target=hypothesis.target,
                    confidence=assessment.confidence_score,
                )
            elif decision == ReviewDecision.REJECTED:
                from framework.notifications.models import NotificationEvent, NotificationMessage, Severity
                message = NotificationMessage(
                    event=NotificationEvent.REVIEW_REJECTED,
                    title="❌ Review Rejected",
                    message=f"Hypothesis {hypothesis.hypothesis_id} rejected ({len(contradictions)} contradictions)",
                    severity=Severity.MEDIUM,
                    metadata={
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "vulnerability_type": hypothesis.vulnerability_type,
                        "target": hypothesis.target,
                        "contradictions": contradictions,
                    },
                )
                self._notification_manager.notify(message)

        return result

    def get_review(self, hypothesis_id: str) -> ReviewResult | None:
        return self._reviews.get(hypothesis_id)

    def get_all_reviews(self) -> list[ReviewResult]:
        return list(self._reviews.values())

    def _calculate_overall_score(self, assessment: ReviewAssessment) -> float:
        overall = (
            assessment.confidence_score * 0.25
            + assessment.severity_score * 0.25
            + assessment.exploitability_score * 0.15
            + assessment.reproducibility_score * 0.15
            + assessment.business_impact_score * 0.10
            + assessment.evidence_completeness_score * 0.10
        )
        return min(max(overall, 0.0), 1.0)

    def _generate_findings(
        self,
        hypothesis: EnhancedHypothesis,
        contradictions: list[str],
        missing_evidence: list[str],
    ) -> list[ReviewFinding]:
        findings: list[ReviewFinding] = []

        for i, contradiction in enumerate(contradictions):
            findings.append(ReviewFinding(
                finding_id=f"finding_{hypothesis.hypothesis_id}_contradiction_{i}",
                issue_type="contradiction",
                description=contradiction,
                severity=ReviewSeverity.MEDIUM,
            ))

        for i, missing in enumerate(missing_evidence):
            findings.append(ReviewFinding(
                finding_id=f"finding_{hypothesis.hypothesis_id}_missing_{i}",
                issue_type="missing_evidence",
                description=missing,
                severity=ReviewSeverity.LOW,
            ))

        return findings

    def _make_decision(
        self,
        assessment: ReviewAssessment,
        contradictions: list[str],
        missing_evidence: list[str],
    ) -> ReviewDecision:
        if assessment.overall_score >= 0.7 and not contradictions:
            return ReviewDecision.APPROVED

        if assessment.overall_score < 0.3 or len(contradictions) > 2:
            return ReviewDecision.REJECTED

        if len(missing_evidence) > 3:
            return ReviewDecision.NEEDS_MORE_EVIDENCE

        return ReviewDecision.NEEDS_REVISION

    def _generate_recommendations(
        self,
        hypothesis: EnhancedHypothesis,
        assessment: ReviewAssessment,
        missing_evidence: list[str],
    ) -> list[str]:
        recommendations: list[str] = []

        if assessment.confidence_score < 0.5:
            recommendations.append("Gather more evidence to increase confidence")

        if assessment.evidence_completeness_score < 0.5:
            recommendations.append("Improve evidence quality and coverage")

        if assessment.reproducibility_score < 0.5:
            recommendations.append("Document clear reproduction steps")

        if not hypothesis.cwe_ids:
            recommendations.append("Map finding to appropriate CWE")

        if not hypothesis.owasp_ids:
            recommendations.append("Map finding to OWASP Top 10")

        for missing in missing_evidence:
            recommendations.append(f"Address: {missing}")

        return recommendations

    def get_statistics(self) -> dict[str, Any]:
        reviews = list(self._reviews.values())

        return {
            "total_reviews": len(reviews),
            "approved": sum(1 for r in reviews if r.decision == ReviewDecision.APPROVED),
            "rejected": sum(1 for r in reviews if r.decision == ReviewDecision.REJECTED),
            "needs_revision": sum(1 for r in reviews if r.decision == ReviewDecision.NEEDS_REVISION),
            "needs_more_evidence": sum(1 for r in reviews if r.decision == ReviewDecision.NEEDS_MORE_EVIDENCE),
            "avg_overall_score": (
                sum(r.assessment.overall_score for r in reviews) / len(reviews) if reviews else 0.0
            ),
        }
