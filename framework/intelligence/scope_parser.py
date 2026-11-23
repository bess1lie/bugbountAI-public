from __future__ import annotations

import json
import logging

from framework.ai.manager import AIManager
from framework.intelligence.models import ScopeDefinition

logger = logging.getLogger(__name__)

class ScopeParser:
    def __init__(self, ai_manager: AIManager):
        self.ai = ai_manager

    async def parse(self, raw_policy: str) -> ScopeDefinition:
        """
        Parses a raw bug bounty policy string into a structured ScopeDefinition.
        """
        if not raw_policy or not raw_policy.strip():
            return ScopeDefinition(raw_policy=raw_policy)

        # We use the AI Manager to extract the structured data from the raw text.
        # In a real scenario, we'd use a registered prompt template.
        prompt = (
            "Extract the bug bounty scope from the following policy text. "
            "Return the result as a JSON object with the following keys: "
            " 'in_scope_assets' (list of strings), "
            " 'out_of_scope_assets' (list of strings), "
            " 'constraints' (list of rules or forbidden actions). "
            "If a field is empty, return an empty list. "
            "\n\nPolicy Text:\n"
            f"{raw_policy}"
        )

        try:
            # Using the AIManager to generate a response.
            # We use a session_id of 'scope_parser' for this utility task.
            response = await self.ai.generate(
                session_id="scope_parser",
                prompt_text=prompt
            )
            
            # Attempt to parse the response as JSON
            # Note: We expect the LLM to return valid JSON based on the prompt.
            # In a production system, we would use a more robust JSON extraction logic.
            data = self._extract_json(response.content)
            
            return ScopeDefinition(
                in_scope_assets=data.get("in_scope_assets", []),
                out_of_scope_assets=data.get("out_of_scope_assets", []),
                constraints=data.get("constraints", []),
                raw_policy=raw_policy
            )
        except Exception as e:
            logger.error("ScopeParser failed to parse policy: %s", e)
            return ScopeDefinition(raw_policy=raw_policy)

    def _extract_json(self, text: str) -> dict:
        """Simple JSON extraction from LLM response."""
        try:
            # Find the first '{' and last '}'
            start = text.find('{')
            end = text.rfind('}') + 1
            if start == -1 or end == 0:
                return {}
            
            return json.loads(text[start:end])
        except (json.JSONDecodeError, ValueError) as e:
            logger.warning("Failed to parse JSON from AI response: %s", e)
            return {}
