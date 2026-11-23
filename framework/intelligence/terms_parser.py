from __future__ import annotations

import json
import logging

from framework.ai.manager import AIManager
from framework.intelligence.models import ProgramTerms

logger = logging.getLogger(__name__)

class TermsParser:
    def __init__(self, ai_manager: AIManager):
        self.ai = ai_manager

    async def parse(self, raw_policy: str) -> ProgramTerms:
        """
        Parses a raw bug bounty policy string into structured ProgramTerms.
        """
        if not raw_policy or not raw_policy.strip():
            return ProgramTerms()

        prompt = (
            "Extract the operational rules and terms from the following bug bounty policy text. "
            "Return the result as a JSON object with the following keys: "
            " 'allowed_testing' (list), 'forbidden_testing' (list), "
            " 'automation_restrictions' (list), 'rate_limit_restrictions' (list), "
            " 'disclosure_policy' (string), 'third_party_restrictions' (list), "
            " 'social_engineering_restrictions' (list), 'physical_testing_restrictions' (list), "
            " 'reporting_requirements' (list), 'safe_harbor' (string). "
            "If a field is missing or not mentioned, use an empty list or empty string. "
            "\n\nPolicy Text:\n"
            f"{raw_policy}"
        )

        try:
            response = await self.ai.generate(
                session_id="terms_parser",
                prompt_text=prompt
            )
            
            data = self._extract_json(response.content)
            
            return ProgramTerms(
                allowed_testing=data.get("allowed_testing", []),
                forbidden_testing=data.get("forbidden_testing", []),
                automation_restrictions=data.get("automation_restrictions", []),
                rate_limit_restrictions=data.get("rate_limit_restrictions", []),
                disclosure_policy=data.get("disclosure_policy", ""),
                third_party_restrictions=data.get("third_party_restrictions", []),
                social_engineering_restrictions=data.get("social_engineering_restrictions", []),
                physical_testing_restrictions=data.get("physical_testing_restrictions", []),
                reporting_requirements=data.get("reporting_requirements", []),
                safe_harbor=data.get("safe_harbor", ""),
            )
        except Exception as e:
            logger.error("TermsParser failed to parse policy: %s", e)
            return ProgramTerms()

    def _extract_json(self, text: str) -> dict:
        try:
            start = text.find('{')
            end = text.rfind('}') + 1
            if start == -1 or end == 0:
                return {}
            return json.loads(text[start:end])
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning("Failed to parse JSON from AI response: %s", e)
            return {}
