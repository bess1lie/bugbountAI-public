from __future__ import annotations

import logging
from typing import List
from .models import RankedHypothesis

logger = logging.getLogger(__name__)

class ROIEngine:
    """
    Deterministic engine to calculate the Return on Investment (ROI) for vulnerability hypotheses.
    ROI is viewed as the 'Expected Value' of pursuing a specific hypothesis.
    """

    # Base reward based on severity/type (Stub for Program Memory)
    BASE_REWARDS = {
        "CRITICAL": 5000.0,
        "HIGH": 2000.0,
        "MEDIUM": 500.0,
        "LOW": 100.0,
    }

    # Weight multiplier based on business risk to the target
    IMPACT_WEIGHTS = {
        "CRITICAL": 1.5,
        "HIGH": 1.2,
        "MEDIUM": 1.0,
        "LOW": 0.7,
    }

    def __init__(self):
        pass

    def _estimate_exploitability(self, hypothesis: RankedHypothesis) -> float:
        """
        Estimates an exploitability score between 0.0 and 1.0.
        Higher means easier to exploit (increasing the ROI).
        """
        score = 0.5  # Base exploitability
        
        text = (hypothesis.title + " " + hypothesis.description + " " + hypothesis.explanation).lower()
        
        # Bonus for indicators of ease
        if any(word in text for word in ["public exploit", "poc available", "automated", "trivial", "metasploit"]):
            score += 0.2
        
        # Penalty for indicators of difficulty
        if any(word in text for word in ["auth required", "complex", "manual", "difficult", "race condition", "blind"]):
            score -= 0.2
            
        return max(0.0, min(1.0, score))

    def calculate_roi(self, hypothesis: RankedHypothesis) -> float:
        """
        Calculates the ROI score for a single hypothesis using the formula:
        roi_score = base_reward * confidence * (1 + exploitability_score) * business_impact_weight
        """
        try:
            # 1. Base Reward (Fallback to MEDIUM if risk label is unknown)
            risk_label = hypothesis.business_risk.upper() if hypothesis.business_risk else "MEDIUM"
            base_reward = self.BASE_REWARDS.get(risk_label, self.BASE_REWARDS["MEDIUM"])
            
            # 2. Confidence
            confidence = max(0.0, min(1.0, hypothesis.confidence))
            
            # 3. Exploitability
            exploitability_score = self._estimate_exploitability(hypothesis)
            
            # 4. Business Impact Weight
            impact_weight = self.IMPACT_WEIGHTS.get(risk_label, self.IMPACT_WEIGHTS["MEDIUM"])
            
            # Formula
            roi_score = base_reward * confidence * (1 + exploitability_score) * impact_weight
            
            return float(roi_score)
            
        except Exception as e:
            logger.error(f"Error calculating ROI for {hypothesis.hypothesis_id}: {e}")
            return 0.0

    def process_hypotheses(self, hypotheses: List[RankedHypothesis]) -> List[RankedHypothesis]:
        """
        Updates a list of hypotheses with their calculated ROI scores.
        """
        for h in hypotheses:
            h.roi_score = self.calculate_roi(h)
        
        return hypotheses
