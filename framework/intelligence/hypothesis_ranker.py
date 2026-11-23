from __future__ import annotations

import json
import logging
from typing import Any, List, Optional, Dict
from framework.ai.manager import AIManager
from framework.intelligence.models import TechnologyAssessment, RankedHypothesis, Evidence
from framework.hypothesis import Hypothesis
from framework.intelligence.ai_advisor import AIAdvisor
from framework.intelligence.roi_engine import ROIEngine
from framework.intelligence.reward_analyzer import RewardAnalyzer
from framework.intelligence.duplicate_detector import DuplicateDetector

logger = logging.getLogger(__name__)

class HypothesisRanker:
    """
    Deteriministic ranking system for security hypotheses.
    Calculates priority based on a weighted formula and provides detailed reasoning.
    """
    
    # Scoring Weights (Must sum to 1.0)
    WEIGHTS = {
        "tech_confidence": 0.25,
        "evidence_confidence": 0.30,
        "business_impact": 0.20,
        "exploitability": 0.15,
        "historical_confidence": 0.10,
    }

    def __init__(self, ai_manager: Optional[AIManager] = None):
        self.ai = ai_manager
        self.advisor = AIAdvisor(ai_manager) if ai_manager else None
        self.roi_engine = ROIEngine()
        self.reward_analyzer = RewardAnalyzer()
        self.duplicate_detector = DuplicateDetector()

    async def rank(
        self, 
        hypotheses: List[Hypothesis], 
        tech_assessments: List[TechnologyAssessment], 
        evidence_list: List[Evidence],
        business_metadata: Optional[Dict[str, Any]] = None
    ) -> List[RankedHypothesis]:
        # 1. Merge duplicate hypotheses (same target and type)
        merged = self._merge_hypotheses(hypotheses)
        
        ranked_list = []
        for hyp_id, hyp in merged.items():
            # 2. Calculate deterministic score and reasoning
            score_data = self._calculate_score(hyp, tech_assessments, evidence_list, business_metadata)
            
            # Initial AI confidence (will be updated by Advisor if available)
            ai_confidence = 1.0
            explanation = score_data["explanation"]
            
            # Extract params for evidence tracking
            params = []
            for e in hyp.evidence:
                import re
                text = e.get("text", "") if isinstance(e, dict) else str(e)
                matches = re.findall(r"param=([a-zA-Z0-9_]+)", text)
                params.extend(matches)
            params = list(set(params))

            # Get detected technologies for this target
            techs = [t.detected_technology for t in tech_assessments if t.detected_technology in hyp.target]

            ranked_hyp = RankedHypothesis(
                hypothesis_id=hyp_id,
                title=hyp.vulnerability_type,
                description=f"Hypothesis for {hyp.target} based on {hyp.pattern_name}",
                confidence=hyp.confidence,
                priority=score_data["priority"],
                impact=score_data["impact"],
                exploitability=score_data["exploitability"],
                business_risk=score_data["business_risk"],
                evidence_count=len(hyp.evidence),
                technology_count=len(techs),
                ai_confidence=ai_confidence,
                final_score=score_data["final_score"],
                explanation=explanation,
                target_url=hyp.target,
                target_params=params,
                detected_technologies=techs
            )
            ranked_list.append(ranked_hyp)

        # 3. Stable Sort: Final Score (Primary), ID (Secondary for determinism)
        ranked_list.sort(key=lambda x: (-x.final_score, x.hypothesis_id))

        # 4. AI Advisory Layer (Refinement)
        if self.advisor:
            opinions = await self.advisor.analyze(ranked_list, tech_assessments, evidence_list)
            if opinions:
                for rh in ranked_list:
                    if rh.hypothesis_id in opinions:
                        opinion = opinions[rh.hypothesis_id]
                        # Refine score: Final = Deterministic + (score_delta * ai_confidence)
                        rh.final_score += (opinion.score_delta * opinion.confidence)
                        rh.ai_confidence = opinion.confidence
                        rh.explanation += f"\nAI Advice: {opinion.reasoning}"
                        rh.business_risk = opinion.business_risk
                        
                        # Set Advisor-specific fields for DecisionEngine
                        rh.advisor_reasoning = opinion.reasoning
                        rh.advisor_confidence = opinion.confidence
                        rh.recommended_action = opinion.recommended_action
                        rh.evidence_used = opinion.evidence_used
                        
                        # We update priority to reflect the new final_score
                        rh.priority = round(rh.final_score * 10, 2)

        # 5. Post-processing (ROI, Rewards, Duplicates)
        ranked_list = self.roi_engine.process_hypotheses(ranked_list)
        ranked_list = self.reward_analyzer.process_hypotheses(ranked_list)
        ranked_list = self.duplicate_detector.detect(ranked_list)

        # Final Stable Sort: ROI and Confidence
        # Primary: Duplicate Confidence (low first), Secondary: Reward, Tertiary: ROI, Quaternary: Confidence, Quintenary: ID
        ranked_list.sort(key=lambda h: (
            h.duplicate_confidence < 0.8, 
            -h.reward_estimate, 
            -h.roi_score, 
            -h.confidence, 
            h.hypothesis_id
        ))

        return ranked_list

    def _merge_hypotheses(self, hypotheses: List[Hypothesis]) -> Dict[str, Hypothesis]:
        merged: Dict[str, Hypothesis] = {}
        for h in hypotheses:
            key = f"{h.target}:{h.vulnerability_type}"
            if key in merged:
                seen = set()
                deduped = []
                for e in merged[key].evidence + h.evidence:
                    sig = json.dumps(e, sort_keys=True) if isinstance(e, dict) else str(e)
                    if sig not in seen:
                        seen.add(sig)
                        deduped.append(e)
                merged[key].evidence = deduped
                merged[key].confidence = max(merged[key].confidence, h.confidence)
            else:
                merged[key] = h
        return merged

    def _calculate_score(self, hyp: Hypothesis, techs: List[TechnologyAssessment], evidence: List[Evidence], business: Optional[Dict]) -> Dict[str, Any]:
        """
        Calculates a deterministic score using a weighted formula.
        Formula: Score = sum(factor * weight)
        """
        reasons = []
        
        # 1. Technology Confidence
        # Average confidence of technologies detected on the target that match the vulnerability
        tech_conf = 0.0
        relevant_techs = [t for t in techs if t.detected_technology in hyp.target]
        if relevant_techs:
            tech_conf = sum(t.confidence for t in relevant_techs) / len(relevant_techs)
        
        tech_contrib = tech_conf * self.WEIGHTS["tech_confidence"]
        reasons.append(f"+ Technology confidence: {tech_conf:.2f} * {self.WEIGHTS['tech_confidence']} = {tech_contrib:.3f}")

        # 2. Evidence Confidence
        # Average confidence of evidence supporting this specific hypothesis
        ev_conf = 0.0
        relevant_ev = [e for e in evidence if any((s.get("text", "") if isinstance(s, dict) else str(s)) in e.content for s in hyp.evidence)]
        if relevant_ev:
            ev_conf = sum(e.confidence for e in relevant_ev) / len(relevant_ev)
        
        ev_contrib = ev_conf * self.WEIGHTS["evidence_confidence"]
        reasons.append(f"+ Evidence confidence: {ev_conf:.2f} * {self.WEIGHTS['evidence_confidence']} = {ev_contrib:.3f}")

        # 3. Business Impact
        biz_impact = 0.5 # Default
        if business and "impact_score" in business:
            biz_impact = float(business["impact_score"])
        
        biz_contrib = biz_impact * self.WEIGHTS["business_impact"]
        reasons.append(f"+ Business impact: {biz_impact:.2f} * {self.WEIGHTS['business_impact']} = {biz_contrib:.3f}")

        # 4. Exploitability
        # Heuristic based on pattern name (e.g. 'automated' patterns are easier to exploit)
        exploitability = 0.5
        if "automated" in hyp.pattern_name.lower():
            exploitability = 0.8
        elif "complex" in hyp.pattern_name.lower():
            exploitability = 0.3
        
        exp_contrib = exploitability * self.WEIGHTS["exploitability"]
        reasons.append(f"+ Exploitability: {exploitability:.2f} * {self.WEIGHTS['exploitability']} = {exp_contrib:.3f}")

        # 5. Historical Confidence
        # Based on the baseline confidence of the hypothesis itself (from the pattern)
        hist_conf = hyp.confidence
        hist_contrib = hist_conf * self.WEIGHTS["historical_confidence"]
        reasons.append(f"+ Historical confidence: {hist_conf:.2f} * {self.WEIGHTS['historical_confidence']} = {hist_contrib:.3f}")

        # Final Sum
        final_score = tech_contrib + ev_contrib + biz_contrib + exp_contrib + hist_contrib
        
        return {
            "final_score": round(final_score, 3),
            "priority": round(final_score * 10, 2),
            "impact": biz_impact,
            "exploitability": exploitability,
            "business_risk": "HIGH" if biz_impact > 0.7 else "MEDIUM" if biz_impact > 0.3 else "LOW",
            "explanation": "Reasoning:\n" + "\n".join(reasons) + f"\nFinal score: {final_score:.3f}"
        }
