from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class ActionClass(str, Enum):
    AUTONOMOUS_ALWAYS = "autonomous_always"
    REQUIRES_HUMAN = "requires_human_confirmation"
    NEVER_ALLOWED = "never_even_with_approval"
    UNKNOWN = "unknown"


class ActionDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRES_HUMAN = "requires_human"
    UNKNOWN = "unknown"


@dataclass
class ActionPolicyResult:
    action_class: ActionClass = ActionClass.UNKNOWN
    decision: ActionDecision = ActionDecision.UNKNOWN
    errors: list[str] = field(default_factory=list)
    matched_category: str | None = None


class ActionPolicyValidator:
    def __init__(self, policy_path: str | Path = "governance/action_policy.json"):
        self.policy_path = Path(policy_path)

    def _load(self) -> dict[str, Any]:
        if not self.policy_path.exists():
            raise FileNotFoundError(f"Action policy file not found: {self.policy_path}")
        return json.loads(self.policy_path.read_text())

    def classify(self, action_type: str) -> ActionPolicyResult:
        result = ActionPolicyResult()
        try:
            data = self._load()
        except (FileNotFoundError, json.JSONDecodeError) as e:
            result.errors.append(str(e))
            return result

        if data.get("default") == "deny":
            if action_type in data.get("categories", {}).get("autonomous_always", []):
                result.action_class = ActionClass.AUTONOMOUS_ALWAYS
                result.decision = ActionDecision.ALLOW
                result.matched_category = "autonomous_always"
            elif action_type in data.get("categories", {}).get("never_even_with_approval", []):
                result.action_class = ActionClass.NEVER_ALLOWED
                result.decision = ActionDecision.DENY
                result.matched_category = "never_even_with_approval"
            elif action_type in data.get("categories", {}).get("requires_human_confirmation", []):
                result.action_class = ActionClass.REQUIRES_HUMAN
                result.decision = ActionDecision.REQUIRES_HUMAN
                result.matched_category = "requires_human_confirmation"
            else:
                result.action_class = ActionClass.UNKNOWN
                result.decision = ActionDecision.REQUIRES_HUMAN
                result.matched_category = "unknown"
                result.errors.append(f"Action '{action_type}' not classified; default requires_human")
        else:
            result.errors.append("action_policy default is not 'deny'")

        return result
