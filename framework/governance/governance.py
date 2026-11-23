from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from framework.governance.scope_validator import ScopeValidator, ScopeValidation
from framework.governance.action_policy_validator import (
    ActionPolicyValidator,
    ActionPolicyResult,
    ActionDecision,
)
from framework.governance.approval_tracker import ApprovalTracker

logger = logging.getLogger(__name__)


@dataclass
class GovernanceResult:
    allowed: bool = False
    requires_human: bool = False
    scope: ScopeValidation | None = None
    policy: ActionPolicyResult | None = None
    errors: list[str] = field(default_factory=list)


class GovernanceDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRES_HUMAN = "requires_human"


class Governance:
    def __init__(
        self,
        scope_path: str | Path = "governance/scope.json",
        policy_path: str | Path = "governance/action_policy.json",
        pending_path: str | Path = "governance/pending_approval.md",
    ):
        self.scope_validator = ScopeValidator(scope_path)
        self.policy_validator = ActionPolicyValidator(policy_path)
        self.approval_tracker = ApprovalTracker(pending_path)

    def check(self, target: str, action_type: str, technique: str | None = None) -> GovernanceResult:
        result = GovernanceResult()

        scope_check = self.scope_validator.validate_target(target)
        result.scope = scope_check

        if not scope_check.is_valid:
            result.errors.extend(scope_check.errors)
            logger.warning("Governance: scope check failed for %s: %s", target, scope_check.errors)

        if technique:
            technique_check = self.scope_validator.validate_technique(technique)
            if technique_check.technique_forbidden:
                result.errors.append(f"Technique '{technique}' is forbidden")
                return result

        policy_check = self.policy_validator.classify(action_type)
        result.policy = policy_check

        if policy_check.decision == ActionDecision.DENY:
            result.errors.extend(policy_check.errors)
            return result

        if policy_check.decision == ActionDecision.REQUIRES_HUMAN:
            if scope_check.is_valid:
                if self.approval_tracker.is_approved(action_type, target):
                    result.allowed = True
                    return result
                result.requires_human = True
                self.approval_tracker.request_approval(
                    action_type, target,
                    f"Action '{action_type}' on '{target}' requires human confirmation",
                )
                return result
            result.errors.append("Scope invalid; cannot request human approval")

        if policy_check.decision == ActionDecision.ALLOW:
            if scope_check.is_valid:
                result.allowed = True
            else:
                result.errors.append("Scope invalid; action denied despite policy allowing it")

        return result

    def check_and_raise(self, target: str, action_type: str, technique: str | None = None) -> None:
        result = self.check(target, action_type, technique)
        if not result.allowed:
            msg = "; ".join(result.errors) if result.errors else "Governance check failed"
            raise PermissionError(f"Governance denied: {msg} (action={action_type}, target={target})")
