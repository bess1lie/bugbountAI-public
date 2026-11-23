from __future__ import annotations

import logging
from typing import List
from .models import RankedHypothesis

logger = logging.getLogger(__name__)

class RewardAnalyzer:
    """
    Deterministic engine to estimate the potential monetary reward for vulnerability hypotheses.
    """

    # Base rewards based on severity/category
    BASE_REWARDS = {
        "CRITICAL": 5000,
        "HIGH": 2000,
        "MEDIUM": 500,
        "LOW": 100,
    }

    def __init__(self):
        pass

    def _get_exploitability_modifier(self, exploitability_score: float) -> float:
        """
        Maps exploitability score (0.0 to 1.0) to a reward modifier between 0.8 and 1.2.
        Higher exploitability (easier) slightly increases the reward estimate 
        as the likelihood of a successful PoC is higher.
        """
        # Linear mapping from [0, 1] to [0.8, 1.2]
        # modifier = 0.8 + (exploitability_score * 0.4)
        return 0.8 + (exploitability_score * 0.4)

    def _get_historical_adjustment(self, hypothesis: RankedHypothesis) -> float:
        """
        Stub for Program Memory. In the future, this will look up historical payouts
        for similar vulnerability types in this specific program.
        """
        return 1.0  # No adjustment currently

    def calculate_reward(self, hypothesis: RankedHypothesis) -> int:
        """
        Calculates the estimated reward for a single hypothesis.
        """
        try:
            # 1. Base Reward
            risk_label = hypothesis.business_risk.upper() if hypothesis.business_risk else "MEDIUM"
            base_reward = self.BASE_REWARDS.get(risk_label, self.BASE_REWARDS["MEDIUM"])
            
            # 2. Exploitability Modifier
            modifier = self._get_exploitability_modifier(hypothesis.exploitability)
            
            # 3. Historical Adjustment
            history_adj = self._get_historical_adjustment(hypothesis)
            
            # Final Estimate
            estimate = base_reward * modifier * history_adj
            
            return int(round(estimate))
            
        except Exception as e:
            logger.error(f"Error calculating reward for {hypothesis.hypothesis_id}: {e}")
            return 0

    def process_hypotheses(self, hypotheses: List[RankedHypothesis]) -> List[RankedHypothesis]:
        """
        Updates a list of hypotheses with their estimated rewards.
        """
        for h in hypotheses:
            h.reward_estimate = self.calculate_reward(h)
        
        return hypotheses
