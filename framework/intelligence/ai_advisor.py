from __future__ import annotations

import logging
import json
from typing import List, Optional, Dict
from framework.ai.manager import AIManager
from framework.intelligence.models import RankedHypothesis, TechnologyAssessment, Evidence, AdvisorResponse
from framework.core.audit_utils import log_event


logger = logging.getLogger(__name__)

logger = logging.getLogger(__name__)

class AIAdvisor:
    """
    Secondary reasoning layer for the Intelligence module.
    Consulted when deterministic ranking confidence is low to provide 
    AI-driven refinement and action suggestions.
    """

    _error_counts: dict[str, int] = {}
    _error_suppressed: dict[str, int] = {}
    _ERROR_LOG_LIMIT = 3

    def __init__(self, ai_manager: Optional[AIManager] = None):
        self.ai = ai_manager

    async def analyze(
        self, 
        hypotheses: List[RankedHypothesis],
        tech_assessments: List[TechnologyAssessment],
        evidence: List[Evidence]
    ) -> Dict[str, AdvisorResponse]:
        """
        Analyzes a list of hypotheses and provides refinements for those 
        with low deterministic confidence.
        """
        results = {}
        for hyp in hypotheses:
            logger.debug(f"analyzing hyp {hyp}")
            if hyp.confidence < 0.7:
                logger.debug(f"hyp.target_url type: {type(hyp.target_url)}")
                relevant_techs = [t for t in tech_assessments if t.detected_technology in hyp.target_url]
                logger.debug(f"hyp.description type: {type(hyp.description)}")
                relevant_ev = [e for e in evidence if any(s in e.content for s in hyp.description)]
                
                response = await self.evaluate_hypothesis(hyp, relevant_techs, relevant_ev)
                results[hyp.hypothesis_id] = response
                
        return results

    async def evaluate_hypothesis(
        self, 
        hypothesis: RankedHypothesis, 
        tech_assessments: List[TechnologyAssessment], 
        evidence: List[Evidence]
    ) -> AdvisorResponse:
        """
        Consults the AI to evaluate a hypothesis when deterministic confidence is low.
        """
        log_event("AI_EVALUATION", hypothesis.hypothesis_id, "Action: evaluate_hypothesis")
        if not self.ai:
            return self._fallback_response("AI Manager not configured")

        prompt = self._build_evaluation_prompt(hypothesis, tech_assessments, evidence)
        
        try:
            response = await self.ai.generate(
                session_id=f"advisor_eval_{hypothesis.hypothesis_id}",
                prompt_text=prompt
            )
            return self._parse_response(response.content)

        except Exception as e:
            err_key = str(e)[:80]
            cls = type(self)
            cls._error_counts[err_key] = cls._error_counts.get(err_key, 0) + 1
            count = cls._error_counts[err_key]
            if count <= cls._ERROR_LOG_LIMIT:
                logger.warning("AIAdvisor.evaluate_hypothesis failed [%d]: %s", count, e)
            elif count == cls._ERROR_LOG_LIMIT + 1:
                logger.warning("AIAdvisor.evaluate_hypothesis: suppressing further identical errors for '%s'", err_key)
            return self._fallback_response(str(e))

    async def explain_hypothesis(
        self, 
        hypothesis: RankedHypothesis, 
        evidence: List[Evidence]
    ) -> str:
        """
        Generates a detailed, human-readable explanation of why this 
        hypothesis was ranked and what a human analyst should look for.
        """
        log_event("AI_EVALUATION", hypothesis.hypothesis_id, "Action: explain_hypothesis")
        if not self.ai:
            return "AI Advisor not available for detailed explanation."

        prompt = (
            f"Explain the following security hypothesis for an analyst:\n"
            f"Hypothesis: {hypothesis.title}\n"
            f"Target: {hypothesis.target_url}\n"
            f"Evidence: {', '.join([e.content for e in evidence])}\n\n"
            f"Provide a professional analysis of why this is a likely vulnerability, "
            f"what the potential impact is, and exactly what to check next."
        )
        
        try:
            response = await self.ai.generate(
                session_id=f"advisor_explain_{hypothesis.hypothesis_id}",
                prompt_text=prompt
            )
            return response.content
        except Exception as e:
            logger.error("AIAdvisor.explain_hypothesis failed: %s", e)
            return "Could not generate explanation at this time."

    async def suggest_next_action(
        self, 
        hypothesis: RankedHypothesis, 
        evidence: List[Evidence]
    ) -> AdvisorResponse:
        """
        Suggests the next technical action to validate the hypothesis.
        """
        log_event("AI_EVALUATION", hypothesis.hypothesis_id, "Action: suggest_next_action")
        if not self.ai:
            return self._fallback_response("AI Manager not configured")

        prompt = (
            f"Given the following hypothesis and evidence, suggest the next best technical action.\n"
            f"Hypothesis: {hypothesis.title}\n"
            f"Target: {hypothesis.target_url}\n"
            f"Evidence: {', '.join([e.content for e in evidence])}\n\n"
            f"Return a JSON object with: 'reasoning' (string), 'confidence' (float 0-1), "
            f"'recommended_action' (detailed technical step), and 'evidence_used' (list of references)."
        )
        
        try:
            response = await self.ai.generate(
                session_id=f"advisor_action_{hypothesis.hypothesis_id}",
                prompt_text=prompt
            )
            return self._parse_response(response.content)
        except Exception as e:
            logger.error("AIAdvisor.suggest_next_action failed: %s", e)
            return self._fallback_response(str(e))

    def _build_evaluation_prompt(self, hyp: RankedHypothesis, techs: List[TechnologyAssessment], evidence: List[Evidence]) -> str:
        tech_str = ", ".join([f"{t.detected_technology} (Conf: {t.confidence})" for t in techs])
        ev_str = "\n".join([f"- {e.content} (Conf: {e.confidence})" for e in evidence])
        
        return (
            f"You are a senior security researcher. Evaluate this hypothesis:\n"
            f"Hypothesis: {hyp.title}\n"
            f"Target: {hyp.target_url}\n"
            f"Detected Tech: {tech_str}\n"
            f"Supporting Evidence:\n{ev_str}\n\n"
            f"Analyze if this is a true positive. Return a JSON object with:\n"
            f"1. 'reasoning': detailed technical justification\n"
            f"2. 'confidence': float (0.0 to 1.0)\n"
            f"3. 'recommended_action': the exact next step to confirm the bug\n"
            f"4. 'evidence_used': list of the most relevant evidence strings\n"
        )

    def _parse_response(self, text: str) -> AdvisorResponse:
        try:
            start = text.find('{')
            end = text.rfind('}') + 1
            if start == -1 or end == 0:
                raise ValueError("No JSON found in response")
            
            data = json.loads(text[start:end])
            return AdvisorResponse(
                reasoning=data.get("reasoning", "No reasoning provided"),
                confidence=float(data.get("confidence", data.get("ai_confidence", data.get("suggested_confidence", 0.0)))),
                recommended_action=data.get("recommended_action", "No action suggested"),
                evidence_used=data.get("evidence_used", []),
                metadata=data
            )

        except Exception as e:
            logger.warning("AIAdvisor failed to parse response: %s", e)
            return self._fallback_response(f"Parsing error: {str(e)}")

    def _fallback_response(self, error_msg: str) -> AdvisorResponse:
        return AdvisorResponse(
            reasoning=f"Fallback: {error_msg}",
            confidence=0.0,
            recommended_action="Manual review required",
            evidence_used=[],
            metadata={"error": error_msg}
        )
