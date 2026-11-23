from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class ReviewDecision(str, Enum):
    APPROVED = "approved"
    REJECTED = "rejected"
    NEEDS_REVISION = "needs_revision"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"


class ReviewSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ReviewAssessment:
    confidence_score: float
    severity_score: float
    exploitability_score: float
    reproducibility_score: float
    business_impact_score: float
    evidence_completeness_score: float
    overall_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "confidence_score": self.confidence_score,
            "severity_score": self.severity_score,
            "exploitability_score": self.exploitability_score,
            "reproducibility_score": self.reproducibility_score,
            "business_impact_score": self.business_impact_score,
            "evidence_completeness_score": self.evidence_completeness_score,
            "overall_score": self.overall_score,
        }


@dataclass
class ReviewFinding:
    finding_id: str
    issue_type: str
    description: str
    severity: ReviewSeverity = ReviewSeverity.MEDIUM
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "issue_type": self.issue_type,
            "description": self.description,
            "severity": self.severity.value,
            "details": self.details,
        }


@dataclass
class ReviewResult:
    hypothesis_id: str
    decision: ReviewDecision
    assessment: ReviewAssessment
    findings: list[ReviewFinding] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    reviewer_notes: str = ""
    reviewed_at: str = ""

    def __post_init__(self) -> None:
        if not self.reviewed_at:
            self.reviewed_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "decision": self.decision.value,
            "assessment": self.assessment.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "contradictions": self.contradictions,
            "missing_evidence": self.missing_evidence,
            "recommendations": self.recommendations,
            "reviewer_notes": self.reviewer_notes,
            "reviewed_at": self.reviewed_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReviewResult:
        assessment = ReviewAssessment(
            confidence_score=data["assessment"]["confidence_score"],
            severity_score=data["assessment"]["severity_score"],
            exploitability_score=data["assessment"]["exploitability_score"],
            reproducibility_score=data["assessment"]["reproducibility_score"],
            business_impact_score=data["assessment"]["business_impact_score"],
            evidence_completeness_score=data["assessment"]["evidence_completeness_score"],
            overall_score=data["assessment"]["overall_score"],
        )
        findings = [
            ReviewFinding(
                finding_id=f["finding_id"],
                issue_type=f["issue_type"],
                description=f["description"],
                severity=ReviewSeverity(f.get("severity", "medium")),
                details=f.get("details", {}),
            )
            for f in data.get("findings", [])
        ]
        return cls(
            hypothesis_id=data["hypothesis_id"],
            decision=ReviewDecision(data["decision"]),
            assessment=assessment,
            findings=findings,
            contradictions=data.get("contradictions", []),
            missing_evidence=data.get("missing_evidence", []),
            recommendations=data.get("recommendations", []),
            reviewer_notes=data.get("reviewer_notes", ""),
            reviewed_at=data.get("reviewed_at", ""),
        )
