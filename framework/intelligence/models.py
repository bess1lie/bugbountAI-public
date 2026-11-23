from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Dict, Any


class EvidenceType(str, Enum):
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    SCREENSHOT = "screenshot"
    MANUAL = "manual"
    PARAMETER = "parameter"
    BODY = "body"
    HEADER = "header"
    COOKIE = "cookie"
    URL = "url"
    DOM = "dom"
    JAVASCRIPT = "javascript"
    API_RESPONSE = "api_response"
    GQL_RESPONSE = "gql_response"
    TECHNOLOGY = "technology"
    THIRD_PARTY = "third_party"
    OOB_INTERACTION = "oob_interaction"


@dataclass
class EnhancedHypothesis:
    hypothesis_id: str
    vulnerability_type: str
    target: str
    confidence: float = 0.5
    evidence: list[Evidence] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    owasp_ids: list[str] = field(default_factory=list)
    business_impact: float = 0.5
    exploitability: float = 0.5
    reproducibility: float = 0.5
    severity: str = "medium"
    metadata: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "vulnerability_type": self.vulnerability_type,
            "target": self.target,
            "confidence": self.confidence,
            "evidence": [e.to_dict() for e in self.evidence],
            "cwe_ids": self.cwe_ids,
            "owasp_ids": self.owasp_ids,
            "business_impact": self.business_impact,
            "exploitability": self.exploitability,
            "reproducibility": self.reproducibility,
            "severity": self.severity,
            "metadata": self.metadata,
            "remediation": self.remediation,
            "created_at": self.created_at,
        }


@dataclass
class ScopeDefinition:
    in_scope_assets: List[str] = field(default_factory=list)
    out_of_scope_assets: List[str] = field(default_factory=list)
    constraints: List[str] = field(default_factory=list)
    raw_policy: str = ""
    
    def to_dict(self) -> dict:
        return {
            "in_scope_assets": self.in_scope_assets,
            "out_of_scope_assets": self.out_of_scope_assets,
            "constraints": self.constraints,
            "raw_policy": self.raw_policy,
        }

@dataclass
class ProgramTerms:
    allowed_testing: List[str] = field(default_factory=list)
    forbidden_testing: List[str] = field(default_factory=list)
    automation_restrictions: List[str] = field(default_factory=list)
    rate_limit_restrictions: List[str] = field(default_factory=list)
    disclosure_policy: str = ""
    third_party_restrictions: List[str] = field(default_factory=list)
    social_engineering_restrictions: List[str] = field(default_factory=list)
    physical_testing_restrictions: List[str] = field(default_factory=list)
    reporting_requirements: List[str] = field(default_factory=list)
    safe_harbor: str = ""

    def to_dict(self) -> dict:
        return {
            "allowed_testing": self.allowed_testing,
            "forbidden_testing": self.forbidden_testing,
            "automation_restrictions": self.automation_restrictions,
            "rate_limit_restrictions": self.rate_limit_restrictions,
            "disclosure_policy": self.disclosure_policy,
            "third_party_restrictions": self.third_party_restrictions,
            "social_engineering_restrictions": self.social_engineering_restrictions,
            "physical_testing_restrictions": self.physical_testing_restrictions,
            "reporting_requirements": self.reporting_requirements,
            "safe_harbor": self.safe_harbor,
        }

@dataclass
class TechnologyAssessment:
    detected_technology: str
    version: Optional[str] = None
    confidence: float = 1.0
    supported_attack_classes: List[str] = field(default_factory=list)
    priority_score: float = 0.0
    reasoning: str = ""
    evidence_references: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "detected_technology": self.detected_technology,
            "version": self.version,
            "confidence": self.confidence,
            "supported_attack_classes": self.supported_attack_classes,
            "priority_score": self.priority_score,
            "reasoning": self.reasoning,
            "evidence_references": self.evidence_references,
        }

@dataclass
class AdvisorResponse:
    reasoning: str
    confidence: float
    recommended_action: str
    evidence_used: List[str]
    score_delta: float = 0.0
    business_risk: str = "MEDIUM"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "reasoning": self.reasoning,
            "confidence": self.confidence,
            "recommended_action": self.recommended_action,
            "evidence_used": self.evidence_used,
            "score_delta": self.score_delta,
            "business_risk": self.business_risk,
            "metadata": self.metadata,
        }

@dataclass
class RankedHypothesis:
    hypothesis_id: str
    title: str
    description: str
    confidence: float
    priority: float
    impact: float
    exploitability: float
    business_risk: str 
    evidence_count: int
    technology_count: int
    ai_confidence: float
    final_score: float
    explanation: str
    roi_score: float = 0.0
    reward_estimate: int = 0
    duplicate_of: Optional[str] = None
    duplicate_confidence: float = 0.0
    target_url: str = ""
    target_params: List[str] = field(default_factory=list)
    detected_technologies: List[str] = field(default_factory=list)
    # Advisor integration
    advisor_reasoning: Optional[str] = None
    advisor_confidence: Optional[float] = None
    recommended_action: Optional[str] = None
    evidence_used: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "hypothesis_id": self.hypothesis_id,
            "title": self.title,
            "description": self.description,
            "confidence": self.confidence,
            "priority": self.priority,
            "impact": self.impact,
            "exploitability": self.exploitability,
            "business_risk": self.business_risk,
            "evidence_count": self.evidence_count,
            "technology_count": self.technology_count,
            "ai_confidence": self.ai_confidence,
            "final_score": self.final_score,
            "explanation": self.explanation,
            "roi_score": self.roi_score,
            "reward_estimate": self.reward_estimate,
            "duplicate_of": self.duplicate_of,
            "duplicate_confidence": self.duplicate_confidence,
            "target_url": self.target_url,
            "target_params": self.target_params,
            "detected_technologies": self.detected_technologies,
            "advisor_reasoning": self.advisor_reasoning,
            "advisor_confidence": self.advisor_confidence,
            "recommended_action": self.recommended_action,
            "evidence_used": self.evidence_used,
        }

@dataclass
class Evidence:
    source: str
    content: str
    confidence: float = 0.5
    evidence_id: str = ""
    evidence_type: EvidenceType = EvidenceType.HTTP_RESPONSE
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        if not self.evidence_id:
            self.evidence_id = f"ev_{int(datetime.now(timezone.utc).timestamp())}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "evidence_type": self.evidence_type.value,
            "content": self.content,
            "source": self.source,
            "confidence": self.confidence,
            "timestamp": self.timestamp,
        }
