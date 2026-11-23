from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from framework.paths import get_patterns_path

logger = logging.getLogger(__name__)

CONFIDENCE_ORDER = ["very_low", "low", "moderate", "high", "critical"]


@dataclass
class ConfidenceFactors:
    independent_confirmations: int = 0
    reproduced_count: int = 0
    reproduced_across_sessions: bool = False
    evidence_completeness: str = "low"
    evidence_specificity: str = "low"
    evidence_attribution: str = "low"
    false_positive_probability: str = "medium"
    surface_coverage_ratio: float = 0.0
    preconditions_explored: bool = False
    matches_known_fp: bool = False
    matches_known_duplicate: bool = False
    duplicate_probability: str = "low"


@dataclass
class ConfidenceResult:
    score: float  # 0.0 to 100.0
    level: str
    details: dict[str, Any]
    should_notify: bool
    discard: bool = False
    caps_applied: list[str] = field(default_factory=list)

class ConfidenceEngine:
    """
    Lean Confidence Engine for Bug Hunting.
    Calculates confidence based on weighted evidence, known patterns, and source reliability.
    """
    
    BASE_EVIDENCE_WEIGHT = 20.0
    SOURCE_WEIGHTS = {
        "http": 1.0,
        "llm": 0.3
    }
    PATTERN_BONUS = 25.0
    FP_PENALTY = 40.0
    
    NOTIFICATION_THRESHOLDS = {
        "low": 40.0,
        "high": 70.0,
        "critical": 90.0
    }

    def __init__(self, patterns_path: str | Path | None = None):
        self.patterns_path = str(get_patterns_path() if patterns_path is None else patterns_path)

    def _load_patterns(self) -> dict[str, Any]:
        try:
            p = Path(self.patterns_path)
            if p.exists():
                import json
                return json.loads(p.read_text())
        except Exception as e:
            logger.warning(f"Failed to load patterns from {self.patterns_path}: {e}")
        return {"confirmed": [], "fp": []}

    def compute(self, hypothesis: Any) -> ConfidenceResult:
        """
        Compute confidence score for a hypothesis.
        hypothesis is expected to have:
        - evidence: list[dict[str, str]] (each with 'source')
        - pattern_name: str
        """
        score = 0.0
        http_evidence_count = 0
        
        # 1. Weighted Evidence
        for ev in hypothesis.evidence:
            source = ev.get("source", "llm")
            weight = self.SOURCE_WEIGHTS.get(source, 0.3)
            score += self.BASE_EVIDENCE_WEIGHT * weight
            if source == "http":
                http_evidence_count += 1
        
        # 2. Pattern Analysis
        patterns = self._load_patterns()
        pattern_name = getattr(hypothesis, "pattern_name", "")
        
        if pattern_name in patterns.get("confirmed", []):
            score += self.PATTERN_BONUS
        
        if pattern_name in patterns.get("fp", []):
            score -= self.FP_PENALTY
            
        # 3. Clamping and Discarding
        if score <= 0:
            return ConfidenceResult(
                score=0.0, 
                level="none", 
                details={"reason": "FP penalty or no evidence"}, 
                should_notify=False, 
                discard=True
            )
            
        final_score = min(100.0, score)
        
        # 4. Notification Logic (HTTP Filter)
        should_notify = False
        if http_evidence_count > 0 and final_score >= self.NOTIFICATION_THRESHOLDS["low"]:
            should_notify = True
            
        level = "low"
        if final_score >= self.NOTIFICATION_THRESHOLDS["critical"]:
            level = "critical"
        elif final_score >= self.NOTIFICATION_THRESHOLDS["high"]:
            level = "high"
        elif final_score >= self.NOTIFICATION_THRESHOLDS["low"]:
            level = "low"
        else:
            level = "very_low"

        return ConfidenceResult(
            score=final_score,
            level=level,
            details={
                "http_evidence": http_evidence_count,
                "total_evidence": len(hypothesis.evidence),
                "raw_score": score
            },
            should_notify=should_notify
        )


class ConfidenceModel(ConfidenceEngine):
    def compute(self, factors: ConfidenceFactors) -> ConfidenceResult:
        caps_applied: list[str] = []
        score = 50.0
        score += max(0, factors.independent_confirmations - 1) * 5
        if factors.reproduced_count == 0:
            score -= 15
            caps_applied.append("reproducibility")
        elif factors.reproduced_count >= 1:
            score += 10
        if factors.evidence_completeness == "low":
            score -= 10
        elif factors.evidence_completeness in ("high", "very_high"):
            score += 5
        if factors.false_positive_probability in ("high", "very_high"):
            score -= 20
            caps_applied.append("fp_ceiling")
        elif factors.false_positive_probability == "very_low":
            score += 5
        if factors.matches_known_duplicate and factors.duplicate_probability in ("high", "very_high"):
            score -= 25
            caps_applied.append("duplicate_ceiling")
        if factors.matches_known_fp:
            score -= 30
            caps_applied.append("fp_ceiling")
        if factors.surface_coverage_ratio < 0.3:
            score -= 10
            caps_applied.append("completeness_ceiling")
        elif factors.surface_coverage_ratio >= 0.8:
            score += 5
        score = max(0.0, min(100.0, score))
        level = "low"
        if score >= 80:
            level = "very_high"
        elif score >= 60:
            level = "high"
        elif score >= 40:
            level = "moderate"
        elif score >= 20:
            level = "low"
        else:
            level = "very_low"
            caps_applied.append("low_confidence")
        return ConfidenceResult(
            score=score,
            level=level,
            caps_applied=caps_applied,
            details={"factors": str(factors)},
            should_notify=score >= 40,
        )
