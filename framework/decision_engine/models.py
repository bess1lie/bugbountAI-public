from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, List


class SourcePool(str):
    HYPOTHESIS = "hypothesis"
    SURFACE_GAP = "surface_gap"
    SURFACE_ANALYSIS = "surface_analysis"
    APPROVAL_RESUME = "approval_resume"
    FALLBACK = "fallback"
    TECH_DISCOVERY = "tech_discovery"


@dataclass
class GateResults:
    novelty: str | None = None
    scope: str | None = None
    governance: str | None = None
    fatigue: str | None = None
    theta: str | None = None

    def all_pass(self) -> bool:
        return all(
            g == "pass" for g in [self.novelty, self.scope, self.governance, self.fatigue, self.theta]
            if g is not None
        )

    def to_dict(self) -> dict[str, str | None]:
        return {
            "novelty": self.novelty,
            "scope": self.scope,
            "governance": self.governance,
            "fatigue": self.fatigue,
            "theta": self.theta,
        }


@dataclass
class CandidateAnnotation:
    expected_value: str = "low"
    confidence: str = "low"
    cost: str = "medium"
    time: str = "medium"
    token_usage: str = "medium"
    risk: str = "low"
    scope_confidence: str = "unmatched"
    novelty: str = "none"
    vulnerability_type: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "expected_value": self.expected_value,
            "confidence": self.confidence,
            "cost": self.cost,
            "time": self.time,
            "token_usage": self.token_usage,
            "risk": self.risk,
            "scope_confidence": self.scope_confidence,
            "novelty": self.novelty,
            "vulnerability_type": self.vulnerability_type,
        }


@dataclass
class Candidate:
    task_id: str
    source_pool: str
    description: str
    annotation: CandidateAnnotation = field(default_factory=CandidateAnnotation)
    gate_results: GateResults = field(default_factory=GateResults)
    priority_score: float = 0.0
    hypothesis_id: str | None = None
    asset_id: str | None = None
    surface_id: str | None = None
    pattern_ref: str | None = None
    signature: str | None = None
    rationale: str = ""
    # Advisor integration
    advisor_reasoning: Optional[str] = None
    advisor_confidence: Optional[float] = None
    recommended_action: Optional[str] = None
    evidence_used: List[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "source_pool": self.source_pool,
            "description": self.description,
            "annotation": self.annotation.to_dict(),
            "gate_results": self.gate_results.to_dict(),
            "priority_score": self.priority_score,
            "hypothesis_id": self.hypothesis_id,
            "asset_id": self.asset_id,
            "surface_id": self.surface_id,
            "pattern_ref": self.pattern_ref,
            "signature": self.signature,
            "rationale": self.rationale,
            "advisor_reasoning": self.advisor_reasoning,
            "advisor_confidence": self.advisor_confidence,
            "recommended_action": self.recommended_action,
            "evidence_used": self.evidence_used,
        }


@dataclass
class DecisionRecord:
    question: str
    answer: str
    evidence_links: list[str] = field(default_factory=list)
    decision: str = ""
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "question": self.question,
            "answer": self.answer,
            "evidence_links": self.evidence_links,
            "decision": self.decision,
            "rationale": self.rationale,
        }


@dataclass
class TaskCandidate:
    pool: str
    priority: float
    candidate: Candidate
    decision_records: list[DecisionRecord] = field(default_factory=list)


class DecisionResult:
    def __init__(
        self,
        task_id: str | None = None,
        source_pool: str | None = None,
        candidate: Candidate | None = None,
        is_idle: bool = False,
        idle_reason: str = "",
        fallback_step: str | None = None,
    ):
        self.task_id = task_id
        self.source_pool = source_pool
        self.candidate = candidate
        self.is_idle = is_idle
        self.idle_reason = idle_reason
        self.fallback_step = fallback_step

    @classmethod
    def idle(cls, reason: str = "", fallback_step: str | None = None) -> DecisionResult:
        return cls(is_idle=True, idle_reason=reason, fallback_step=fallback_step)

    @classmethod
    def selected(cls, candidate: Candidate) -> DecisionResult:
        return cls(
            task_id=candidate.task_id,
            source_pool=candidate.source_pool,
            candidate=candidate,
        )
