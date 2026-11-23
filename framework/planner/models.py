from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SubtaskStatus(str, Enum):
    PLANNED = "PLANNED"
    READY = "READY"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    SUPERSEDED = "SUPERSEDED"


class PlanStatus(str, Enum):
    BUILDING = "BUILDING"
    READY = "READY"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    SUPERSEDED = "SUPERSEDED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"


class RiskComponent(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    FORBIDDEN = "forbidden"


class RequiredPermission(str, Enum):
    AUTONOMOUS = "autonomous"
    REQUIRES_HUMAN_CONFIRMATION = "requires_human_confirmation"
    NEVER = "never"


class ExpectedOutputType(str, Enum):
    SURFACE_EXPANSION = "surface_expansion"
    HYPOTHESIS_STATUS_TRANSITION = "hypothesis_status_transition"
    TECHNOLOGY_CONFIRMATION = "technology_confirmation"
    NO_NEW_INFO = "no_new_info"
    DUPLICATE_IDENTIFICATION = "duplicate_identification"


class InformationGain(str, Enum):
    LOW = "low"
    INCREMENTAL = "incremental"
    HIGH = "high"


class ReplanTriggerType(str, Enum):
    SCOPE_CHANGED = "scope_changed"
    NEW_FINDING = "new_finding"
    PRIORITY_RECOMPUTED = "priority_recomputed"
    EXECUTION_FAILED = "execution_failed"
    RECOVERY_RESTORED = "recovery_restored"
    HUMAN_DECIDED = "human_decided"


class WaitingReasonState(str, Enum):
    SCOPE_LOST = "scope_lost"
    SCOPE_AMBIGUOUS = "scope_ambiguous"
    AWAITING_HUMAN_APPROVAL = "awaiting_human_approval"
    NO_TASK_ABOVE_THETA = "no_task_above_theta"
    FATIGUE_THRESHOLD_REACHED = "fatigue_threshold_reached"
    SESSION_SOFT_BUDGET_REACHED = "session_soft_budget_reached"
    RECOVERY_IN_PROGRESS = "recovery_in_progress"
    NO_TASKS_ANY = "no_tasks_any"


class BlockedReason(str, Enum):
    SCOPE_AMBIGUOUS = "scope_ambiguous"
    SCOPE_UNMATCHED = "scope_unmatched"
    DEPENDENCY_PENDING = "dependency_pending"
    GOVERNANCE_NEVER = "governance_never"
    APPROVAL_REQUIRED = "approval_required"
    FATIGUE_ACTIVE = "fatigue_active"
    CHECKPOINT_PARANOIA = "checkpoint_paranoia"


@dataclass
class RiskLevel:
    scope_risk: RiskComponent = RiskComponent.LOW
    governance_risk: RiskComponent = RiskComponent.LOW
    third_party_risk: RiskComponent = RiskComponent.LOW
    composite: RiskComponent = RiskComponent.LOW

    def compute(self) -> RiskComponent:
        values = [self.scope_risk, self.governance_risk, self.third_party_risk]
        order = [RiskComponent.LOW, RiskComponent.MODERATE, RiskComponent.HIGH, RiskComponent.FORBIDDEN]
        max_idx = max(order.index(v) for v in values)
        self.composite = order[max_idx]
        return self.composite

    def to_dict(self) -> dict[str, str]:
        return {
            "scope_risk": self.scope_risk.value,
            "governance_risk": self.governance_risk.value,
            "third_party_risk": self.third_party_risk.value,
            "composite": self.composite.value,
        }


@dataclass
class SubtaskGateStatus:
    scope: str = "not_checked"
    governance: str = "not_checked"
    novelty: str = "not_checked"
    theta: str = "not_checked"

    def to_dict(self) -> dict[str, str]:
        return {
            "scope": self.scope,
            "governance": self.governance,
            "novelty": self.novelty,
            "theta": self.theta,
        }


@dataclass
class Subtask:
    subtask_id: str
    sequence_index: int
    capability_id: str
    action_class: str = "autonomous"
    params_hash: str = ""
    target_signature: str = ""
    expected_outputs: list[str] = field(default_factory=list)
    expected_information_gain: str = "incremental"
    risk_level: RiskLevel = field(default_factory=RiskLevel)
    required_permissions: str = "autonomous"
    completion_criteria: list[str] = field(default_factory=list)
    failure_conditions: list[str] = field(default_factory=list)
    rollback_strategy: str = ""
    gate_status: SubtaskGateStatus = field(default_factory=SubtaskGateStatus)
    status: SubtaskStatus = SubtaskStatus.PLANNED

    def to_dict(self) -> dict[str, Any]:
        return {
            "subtask_id": self.subtask_id,
            "sequence_index": self.sequence_index,
            "capability_id": self.capability_id,
            "action_class": self.action_class,
            "params_hash": self.params_hash,
            "target_signature": self.target_signature,
            "expected_outputs": self.expected_outputs,
            "expected_information_gain": self.expected_information_gain,
            "risk_level": self.risk_level.to_dict(),
            "required_permissions": self.required_permissions,
            "completion_criteria": self.completion_criteria,
            "failure_conditions": self.failure_conditions,
            "rollback_strategy": self.rollback_strategy,
            "gate_status": self.gate_status.to_dict(),
            "status": self.status.value,
        }


@dataclass
class ExecutionPlan:
    plan_id: str
    objective: str
    parent_task_id: str
    subtasks: list[Subtask] = field(default_factory=list)
    expected_outputs: list[str] = field(default_factory=list)
    required_inputs: list[str] = field(default_factory=list)
    dependencies: dict[str, Any] = field(default_factory=dict)
    risk_level: RiskLevel = field(default_factory=RiskLevel)
    required_permissions: list[str] = field(default_factory=list)
    estimated_cost: str = "medium"
    estimated_tokens: str = "medium"
    estimated_time: str = "medium"
    expected_information_gain: str = "incremental"
    rollback_strategy: str = ""
    completion_criteria: list[str] = field(default_factory=list)
    failure_conditions: list[str] = field(default_factory=list)
    next_plan_candidates: list[dict[str, Any]] = field(default_factory=list)
    status: PlanStatus = PlanStatus.BUILDING
    parent_task_source_pool: str = ""
    priority_snapshot: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "objective": self.objective,
            "parent_task_id": self.parent_task_id,
            "subtasks": [s.to_dict() for s in self.subtasks],
            "expected_outputs": self.expected_outputs,
            "required_inputs": self.required_inputs,
            "dependencies": self.dependencies,
            "risk_level": self.risk_level.to_dict(),
            "required_permissions": self.required_permissions,
            "estimated_cost": self.estimated_cost,
            "estimated_tokens": self.estimated_tokens,
            "estimated_time": self.estimated_time,
            "expected_information_gain": self.expected_information_gain,
            "rollback_strategy": self.rollback_strategy,
            "completion_criteria": self.completion_criteria,
            "failure_conditions": self.failure_conditions,
            "next_plan_candidates": self.next_plan_candidates,
            "status": self.status.value,
            "parent_task_source_pool": self.parent_task_source_pool,
            "priority_snapshot": self.priority_snapshot,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecutionPlan:
        subtasks = [Subtask(**s) if isinstance(s, dict) else s for s in data.get("subtasks", [])]
        risk = RiskLevel(**data.get("risk_level", {}))
        return cls(
            plan_id=data["plan_id"],
            objective=data.get("objective", ""),
            parent_task_id=data.get("parent_task_id", ""),
            subtasks=subtasks,
            expected_outputs=data.get("expected_outputs", []),
            required_inputs=data.get("required_inputs", []),
            dependencies=data.get("dependencies", {}),
            risk_level=risk,
            required_permissions=data.get("required_permissions", []),
            estimated_cost=data.get("estimated_cost", "medium"),
            estimated_tokens=data.get("estimated_tokens", "medium"),
            estimated_time=data.get("estimated_time", "medium"),
            expected_information_gain=data.get("expected_information_gain", "incremental"),
            rollback_strategy=data.get("rollback_strategy", ""),
            completion_criteria=data.get("completion_criteria", []),
            failure_conditions=data.get("failure_conditions", []),
            next_plan_candidates=data.get("next_plan_candidates", []),
            status=PlanStatus(data.get("status", "BUILDING")),
            parent_task_source_pool=data.get("parent_task_source_pool", ""),
            priority_snapshot=data.get("priority_snapshot", 0.0),
        )


@dataclass
class BlockedTask:
    task_id: str
    blocked_reason: str
    blocked_reason_enum: str
    blocked_since: str = ""
    unblock_trigger: str = ""
    linked_pending_approval_ref: str = ""
    linked_dependency_task_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "blocked_reason": self.blocked_reason,
            "blocked_reason_enum": self.blocked_reason_enum,
            "blocked_since": self.blocked_since,
            "unblock_trigger": self.unblock_trigger,
            "linked_pending_approval_ref": self.linked_pending_approval_ref,
            "linked_dependency_task_id": self.linked_dependency_task_id,
        }


@dataclass
class ReplanTrigger:
    trigger_id: str
    trigger_type: str
    triggered_at: str
    affected_plan_id: str = ""
    superseded_at: str = ""
    replan_strategy: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "trigger_id": self.trigger_id,
            "trigger_type": self.trigger_type,
            "triggered_at": self.triggered_at,
            "affected_plan_id": self.affected_plan_id,
            "superseded_at": self.superseded_at,
            "replan_strategy": self.replan_strategy,
        }
