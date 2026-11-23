from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from framework.state_manager.manager import StateManager, Role
from framework.state_manager.models import (
    AuditEntry, ChangeType, utcnow, TaskStatus,
)
from framework.execution_engine import ExecutionEngine, ExecutionTask
from framework.planner.models import (
    ExecutionPlan, Subtask, SubtaskStatus, PlanStatus,
    RiskLevel, RiskComponent, RequiredPermission,
    WaitingReasonState, BlockedTask,
    ReplanTrigger,
)
from framework.planner.dag import DAGBuilder, CycleError
from framework.planner.budget import BudgetEstimator
from framework.target_manager.manager import TargetManager
from framework.paths import get_planner_state_path

logger = logging.getLogger(__name__)

MAX_REPLANS_PER_TASK = 3


class PlannerError(Exception):
    pass


class Planner:
    def __init__(
        self,
        state_manager: StateManager,
        execution_engine: ExecutionEngine,
        target_manager: TargetManager,
        planner_state_path: str | Path | None = None,
        notification_manager: Any = None,
        confirmation_manager: Any = None,
    ):
        self.state = state_manager
        self.tm = target_manager
        self.engine = execution_engine
        self.planner_state_path = Path(
            planner_state_path if planner_state_path is not None else get_planner_state_path()
        )
        self._notification_manager = notification_manager
        self._confirmation_manager = confirmation_manager

        self._current_plan: ExecutionPlan | None = None
        self._replan_count: dict[str, int] = {}
        self._blocked_tasks: dict[str, BlockedTask] = {}
        self._replan_triggers: list[ReplanTrigger] = []
        self._waiting_reason: dict[str, Any] = {}
        self._metrics: dict[str, Any] = {
            "plans_built": 0,
            "replans": 0,
            "cancelled_tasks": 0,
            "completed_tasks": 0,
        }
        self._load_saved_state()

    async def cycle(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "status": "idle",
            "plan_id": None,
            "subtask_outcomes": [],
            "waiting": False,
        }

        state = self._load_state()

        # Replan check: if state changed while we had a plan, supersede it
        if self.recompute_needed(state):
            self.supersede_current_plan("State revision changed", "PRIORITY_RECOMPUTED")
            state = self._load_state()  # Reload after supersede

        if self._check_sticky_alerts(state):
            self._enter_standby(state, "sticky_alert_active")
            result["status"] = "standby"
            result["waiting"] = True
            return result

        task_id = self._get_current_task(state)
        if not task_id:
            self._wait_for_task(state)
            result["status"] = "wait_for_task"
            result["waiting"] = True
            return result

        plan = self._build_plan(state, task_id)
        if plan is None:
            self._enter_standby(state, "plan_build_failed")
            result["status"] = "standby"
            return result

        self._current_plan = plan
        self._write_plan_to_state(plan)

        outcomes = await self._execute_plan(plan)
        result["plan_id"] = plan.plan_id
        result["subtask_outcomes"] = outcomes

        self._update_state_after_execution(plan, outcomes)
        self._save_state()

        if self._all_subtasks_completed(plan):
            result["status"] = "completed"
            self._metrics["completed_tasks"] += 1
        elif self._any_subtask_failed(plan):
            result["status"] = "failed"
            self._metrics["cancelled_tasks"] += 1
        else:
            result["status"] = "partial"

        self._notify_plan_result(plan, result["status"], outcomes)

        return result

    def _notify_plan_result(self, plan: ExecutionPlan, status: str, outcomes: list[dict[str, Any]]) -> None:
        if not self._notification_manager:
            return
        from framework.notifications.models import NotificationEvent, NotificationMessage, Severity
        completed = sum(1 for o in outcomes if o["status"] == "COMPLETED")
        failed = sum(1 for o in outcomes if o["status"] == "FAILED")
        message = NotificationMessage(
            event=NotificationEvent.PLAN_CREATED,
            title=f"📋 Plan {status}: {plan.plan_id}",
            message=f"Plan {plan.plan_id}: {completed}/{len(plan.subtasks)} completed, {failed} failed",
            severity=Severity.INFO if status == "completed" else Severity.HIGH,
            metadata={
                "plan_id": plan.plan_id,
                "task_id": plan.parent_task_id,
                "status": status,
                "subtasks_total": len(plan.subtasks),
                "subtasks_completed": completed,
                "subtasks_failed": failed,
            },
        )
        self._notification_manager.notify(message)

    def _load_state(self) -> dict[str, Any]:
        state: dict[str, Any] = {}
        for fname in ["current_state.json", "research_state.json",
                       "hypothesis_state.json", "task_queue.json"]:
            try:
                state[fname.replace(".json", "")] = self.state.read(fname)
            except Exception as e:
                logger.warning("Planner: could not read %s: %s", fname, e)
                state[fname.replace(".json", "")] = {}
        return state

    def _check_sticky_alerts(self, state: dict[str, Any]) -> bool:
        cs = state.get("current_state", {})
        alerts = cs.get("alerts", {})
        return alerts.get("scope_lost") is True or alerts.get("scope_ambiguous") is True

    def _get_current_task(self, state: dict[str, Any]) -> str | None:
        cs = state.get("current_state", {})
        current_task = cs.get("current_task", {}) or {}
        task_id = current_task.get("task_id")
        return task_id if task_id else None

    def _get_task_details(self, state: dict[str, Any], task_id: str) -> dict[str, Any] | None:
        tq = state.get("task_queue", {})
        queue = tq.get("queue", {})
        if isinstance(queue, dict):
            tasks = queue.get("structure", [])
        else:
            tasks = queue if isinstance(queue, list) else []
        for t in tasks:
            t_identity = t.get("identity", {})
            if t_identity.get("task_id") == task_id:
                return t
        return None

    def _wait_for_task(self, state: dict[str, Any]) -> None:
        self._waiting_reason = {
            "state": WaitingReasonState.NO_TASKS_ANY.value,
            "since": utcnow(),
            "reason_detail": "No current_task selected by DecisionEngine",
        }
        self._write_waiting_state()

    def _enter_standby(self, state: dict[str, Any], reason: str) -> None:
        self._waiting_reason = {
            "state": WaitingReasonState.SCOPE_LOST.value,
            "since": utcnow(),
            "reason_detail": reason,
        }
        self._write_waiting_state()

    def _build_plan(self, state: dict[str, Any], task_id: str) -> ExecutionPlan | None:
        # If we already have a plan for this task, reuse it
        if self._current_plan and self._current_plan.parent_task_id == task_id:
            return self._current_plan

        task = self._get_task_details(state, task_id)
        if task is None:
            logger.warning("Planner: task %s not found in queue", task_id)
            return None

        task_source = task.get("source", {})
        source_pool = task_source.get("source_pool", "unknown")
        priority_snapshot = task.get("priority", {}).get("composite_priority", 0.0)
        asset_id = task.get("links", {}).get("asset_id", "unknown")
        hypothesis_id = task_source.get("hypothesis_id")

        # Use TargetManager for metadata
        target_obj = self.tm.get_target(asset_id)
        if not target_obj:
            logger.warning("Planner: target %s not found in TargetManager", asset_id)
            # We continue with defaults but this is a warning
            pass
        else:
            pass
        
        plan_id = f"plan_{task_id}_{utcnow()[:19].replace(':', '')}"

        if hypothesis_id:
            target_sig = hypothesis_id
            subtasks = DAGBuilder.build_for_hypothesis(hypothesis_id, asset_id, target_sig)
        elif "gql" in source_pool or "graphql" in source_pool:
            target_sig = asset_id
            subtasks = DAGBuilder.build_for_gql(target_sig, "", asset_id)
        elif source_pool in ("surface_gap", "surface_analysis", "fallback"):
            target_sig = target_obj.domain if target_obj else asset_id
            # Skip recon for imported targets (graph already seeded)
            tags = getattr(target_obj, 'tags', []) if target_obj else []
            if "skip_recon" in tags:
                subtasks = DAGBuilder.build_minimal(target_sig, "", asset_id)
                logger.info("Planner: skip_recon for %s — building minimal plan", asset_id)
            else:
                subtasks = DAGBuilder.build_for_recon(target_sig, "", asset_id)
        else:
            target_sig = asset_id
            # Skip recon for imported targets (graph already seeded)
            tags = getattr(target_obj, 'tags', []) if target_obj else []
            if "skip_recon" in tags:
                subtasks = DAGBuilder.build_minimal(target_sig, "", asset_id)
                logger.info("Planner: skip_recon for %s — building minimal plan", asset_id)
            else:
                subtasks = DAGBuilder.build_for_recon(target_sig, "", asset_id)

        budget = BudgetEstimator.estimate_plan(subtasks)
        information_gain = BudgetEstimator.estimate_information_gain(source_pool, priority_snapshot)

        plan = ExecutionPlan(
            plan_id=plan_id,
            objective=f"Execute task {task_id} from {source_pool}",
            parent_task_id=task_id,
            subtasks=subtasks,
            expected_outputs=[eo for s in subtasks for eo in s.expected_outputs],
            risk_level=RiskLevel(
                scope_risk=RiskComponent.LOW,
                governance_risk=RiskComponent.LOW,
                third_party_risk=RiskComponent.LOW,
            ),
            required_permissions=[RequiredPermission.AUTONOMOUS.value],
            estimated_cost=budget["estimated_cost"],
            estimated_tokens=budget["estimated_tokens"],
            estimated_time=budget["estimated_time"],
            expected_information_gain=information_gain,
            completion_criteria=["all subtasks completed"],
            failure_conditions=["any subtask failed irrecoverably"],
            status=PlanStatus.READY,
            parent_task_source_pool=source_pool,
            priority_snapshot=priority_snapshot,
        )
        logger.debug(f"Plan {plan_id} built with {len(subtasks)} subtasks")
        plan.risk_level.compute()
        self._metrics["plans_built"] += 1
        return plan

    def _write_plan_to_state(self, plan: ExecutionPlan) -> None:
        try:
            current = self.state.read("current_state.json")
            current["planner_status"] = {
                "last_plan_id": plan.plan_id,
                "last_plan": plan.to_dict(),
                "status": plan.status.value,
                "subtasks_total": len(plan.subtasks),
                "subtasks_completed": 0,
                "subtasks_failed": 0,
                "subtasks_awaiting_approval": 0,
            }
            current["selected_action"] = {
                "ready_for_execution": True,
                "plan_id": plan.plan_id,
                "action": f"plan_{plan.plan_id}",
                "outcome_ref": None,
                "result_summary": None,
            }
            self.state.write("current_state.json", current, Role.PLANNER,
                              reason=f"Plan {plan.plan_id} created for task {plan.parent_task_id}")

            self._update_task_status(plan.parent_task_id, TaskStatus.PLANNED.value,
                                      f"Plan {plan.plan_id} assigned")
        except Exception as e:
            logger.error("Planner: failed to write plan to state: %s", e)

    async def _execute_plan(self, plan: ExecutionPlan) -> list[dict[str, Any]]:
        outcomes: list[dict[str, Any]] = []
        dag = DAGBuilder()
        for subtask in plan.subtasks:
            dag.add_subtask(subtask)

        try:
            ordered = dag.topological_sort()
        except CycleError:
            logger.error("Planner: cycle detected in plan %s, marking all FAILED", plan.plan_id)
            for st in plan.subtasks:
                st.status = SubtaskStatus.FAILED
                outcomes.append({
                    "subtask_id": st.subtask_id,
                    "status": "FAILED",
                    "error": "cycle_detected",
                })
            return outcomes

        for subtask in ordered:
            # Skip already completed or failed subtasks (e.g., after restart recovery)
            if subtask.status in (SubtaskStatus.COMPLETED, SubtaskStatus.FAILED):
                outcomes.append({
                    "subtask_id": subtask.subtask_id,
                    "capability_id": subtask.capability_id,
                    "status": subtask.status.value,
                    "success": subtask.status == SubtaskStatus.COMPLETED,
                    "data_count": 0,
                    "error": "",
                    "artifact_path": "",
                    "duration": 0.0,
                    "run_id": "",
                })
                continue

            # Check for Human Confirmation
            if subtask.required_permissions == "requires_human_confirmation":
                if self._confirmation_manager:
                    logger.info("Planner: subtask %s requires human confirmation", subtask.subtask_id)
                    # For simplicity, we use subtask_id as reference
                    # In a real system, we'd pass the full hypothesis context
                    from framework.hypothesis import Hypothesis
                    # We need a dummy hypothesis to pass to request_confirmation
                    # In a real system, this would come from the task/plan
                    dummy_hyp = Hypothesis(
                        vulnerability_type="Unknown",
                        target="unknown",
                        confidence=0.0,
                        evidence=[],
                        remediation="",
                        pattern_name="requires_confirmation"
                    )
                    
                    await self._confirmation_manager.request_confirmation(
                        task_id=subtask.subtask_id,
                        hypothesis=dummy_hyp
                    )
                    subtask.status = SubtaskStatus.AWAITING_APPROVAL
                    self._update_subtask_status_in_state(subtask)
                    
                    # Return outcomes so far and stop execution of this plan
                    outcomes.append({
                        "subtask_id": subtask.subtask_id,
                        "status": "AWAITING_APPROVAL",
                        "error": "waiting_for_human",
                    })
                    return outcomes

            subtask.status = SubtaskStatus.IN_PROGRESS
            self._update_subtask_status_in_state(subtask)

            execution_task = ExecutionTask(
                capability_id=subtask.capability_id,
                target=subtask.target_signature,
                params={},
                timeout=120,
            )

            try:
                record = self.engine.execute(execution_task)
                if record.result.success:
                    subtask.status = SubtaskStatus.COMPLETED
                else:
                    subtask.status = SubtaskStatus.FAILED
                    logger.debug(f"Subtask {subtask.subtask_id} failed: {record.result.error}")
                outcomes.append({
                    "subtask_id": subtask.subtask_id,
                    "capability_id": subtask.capability_id,
                    "status": subtask.status.value,
                    "success": record.result.success,
                    "data_count": len(record.result.data),
                    "error": record.result.error,
                    "artifact_path": record.result.artifact_path,
                    "duration": record.result.duration_seconds,
                    "run_id": record.run_id,
                })
            except Exception as e:
                subtask.status = SubtaskStatus.FAILED
                logger.debug(f"Subtask {subtask.subtask_id} exception: {e}")
                outcomes.append({
                    "subtask_id": subtask.subtask_id,
                    "capability_id": subtask.capability_id,
                    "status": "FAILED",
                    "error": str(e),
                })


            self._update_subtask_status_in_state(subtask)

            if subtask.status == SubtaskStatus.FAILED and "irrecoverable" in subtask.failure_conditions:
                break

        return outcomes

    def _update_state_after_execution(
        self, plan: ExecutionPlan, outcomes: list[dict[str, Any]],
    ) -> None:
        try:
            current = self.state.read("current_state.json")

            completed = sum(1 for o in outcomes if o["status"] == "COMPLETED")
            failed = sum(1 for o in outcomes if o["status"] == "FAILED")
            total = len(plan.subtasks)

            plan_status = PlanStatus.IN_PROGRESS
            task_status = TaskStatus.IN_PROGRESS.value

            if self._all_subtasks_completed(plan):
                plan_status = PlanStatus.COMPLETED
                task_status = TaskStatus.COMPLETED.value
            elif failed > 0:
                plan_status = PlanStatus.FAILED if failed == total else PlanStatus.CANCELLED
                task_status = TaskStatus.FAILED.value if failed == total else TaskStatus.CANCELLED.value

            current["planner_status"]["status"] = plan_status.value
            current["planner_status"]["subtasks_completed"] = completed
            current["planner_status"]["subtasks_failed"] = failed
            current["selected_action"]["ready_for_execution"] = False
            current["selected_action"]["outcome_ref"] = f"{plan.plan_id}/outcomes"
            current["selected_action"]["result_summary"] = {
                "total": total, "completed": completed, "failed": failed,
                "outcomes": outcomes,
            }

            self.state.write("current_state.json", current, Role.PLANNER,
                              reason=f"Plan {plan.plan_id} completed: {completed}/{total}")

            self._update_task_status(plan.parent_task_id, task_status,
                                      f"Plan {plan.plan_id} {plan_status.value}: {completed}/{total}")

            for outcome in outcomes:
                audit = AuditEntry(
                    ts=utcnow(),
                    revision=0,
                    changed_by_role=Role.PLANNER.value,
                    file="<execution>",
                    field_path=f"subtasks/{outcome['subtask_id']}",
                    change_type=ChangeType.STATUS_TRANSITION.value,
                    prev_value_ref="IN_PROGRESS",
                    new_value_ref=outcome["status"],
                    reason=f"Subtask {outcome['subtask_id']}: {outcome.get('error', 'ok')}",
                    evidence_link=outcome.get("artifact_path"),
                )
                self.state._append_audit(audit)

            if task_status in (TaskStatus.COMPLETED.value, TaskStatus.CANCELLED.value):
                cs = self.state.read("current_state.json")
                cs["current_task"] = {
                    "task_id": None, "source_pool": None,
                    "selected_at": utcnow(), "priority_snapshot": None,
                }
                self.state.write("current_state.json", cs, Role.PLANNER,
                                  reason=f"Task {plan.parent_task_id} {task_status}, cleared current_task")
        except Exception as e:
            logger.error("Planner: failed to update state after execution: %s", e)

    def _update_subtask_status_in_state(self, subtask: Subtask) -> None:
        try:
            current = self.state.read("current_state.json")
            plan_data = current.get("planner_status", {}).get("last_plan")
            if plan_data:
                for i, st in enumerate(plan_data.get("subtasks", [])):
                    if st.get("subtask_id") == subtask.subtask_id:
                        plan_data["subtasks"][i] = subtask.to_dict()
                        break
                current["planner_status"]["last_plan"] = plan_data
                self.state.write("current_state.json", current, Role.PLANNER,
                                  reason=f"Subtask {subtask.subtask_id} -> {subtask.status.value}",
                                  skip_invariants=True)
        except Exception as e:
            logger.warning("Planner: failed to update subtask status: %s", e)

    def _update_task_status(self, task_id: str, new_status: str, reason: str) -> None:
        try:
            tq = self.state.read("task_queue.json")
            queue = tq.get("queue", {})
            if isinstance(queue, dict):
                tasks = queue.get("structure", [])
            else:
                tasks = queue if isinstance(queue, list) else []

            for i, t in enumerate(tasks):
                t_identity = t.get("identity", {})
                if t_identity.get("task_id") == task_id:
                    tasks[i]["status"] = {
                        "current": new_status,
                        "entered_at": utcnow(),
                    }
                    break

            if isinstance(queue, dict):
                tq["queue"]["structure"] = tasks
                tq["revision"] = (tq.get("revision", 0) or 0) + 1

            self.state.write("task_queue.json", tq, Role.PLANNER,
                              reason=f"Task {task_id} -> {new_status}: {reason}")
        except Exception as e:
            logger.warning("Planner: failed to update task status: %s", e)

    def _write_waiting_state(self) -> None:
        try:
            wr = self._waiting_reason
            planner_status = {
                "waiting_state": wr.get("state"),
                "waiting_since": wr.get("since"),
                "waiting_reason": wr.get("reason_detail"),
            }
            current = self.state.read("current_state.json")
            current["planner_status"] = {**current.get("planner_status", {}), **planner_status}
            self.state.write("current_state.json", current, Role.PLANNER,
                              reason=f"Planner waiting: {wr.get('reason_detail', 'unknown')}",
                              skip_invariants=True)
        except Exception as e:
            logger.warning("Planner: failed to write waiting state: %s", e)

    def _load_saved_state(self) -> None:
        try:
            if not self.planner_state_path.exists():
                return
            raw = self.planner_state_path.read_text()
            saved = json.loads(raw)
            plan_dict = saved.get("current_plan")
            if plan_dict:
                try:
                    plan = ExecutionPlan.from_dict(plan_dict)
                    for st in plan.subtasks:
                        if st.status in (SubtaskStatus.IN_PROGRESS, SubtaskStatus.AWAITING_APPROVAL):
                            st.status = SubtaskStatus.FAILED
                    self._current_plan = plan
                    logger.info("Planner: restored current_plan %s (%d subtasks) from %s",
                                plan.plan_id, len(plan.subtasks), self.planner_state_path)
                except Exception as e:
                    logger.warning("Planner: failed to restore current_plan: %s", e)
            self._waiting_reason = saved.get("waiting_reason", {})
            for bt_dict in saved.get("blocked_tasks", []):
                bt = BlockedTask(**bt_dict)
                self._blocked_tasks[bt.task_id] = bt
            for rt_dict in saved.get("replan_triggers", []):
                self._replan_triggers.append(ReplanTrigger(**rt_dict))
            saved_metrics = saved.get("metrics_session_subset", {})
            if saved_metrics:
                self._metrics.update(saved_metrics)
            saved_replan_count = saved.get("replan_count", {})
            if saved_replan_count:
                self._replan_count.update(saved_replan_count)
            logger.info("Planner: restored state: replans=%d, blocked=%d, triggers=%d",
                        len(self._replan_count), len(self._blocked_tasks), len(self._replan_triggers))
        except Exception as e:
            logger.warning("Planner: failed to load saved state: %s", e)

    def _save_state(self) -> None:
        try:
            cs_revision = self.state.read("current_state.json").get("revision", 0)
        except Exception:
            cs_revision = 0
        state_snapshot = {
            "planner_revision": cs_revision,
            "current_plan": self._current_plan.to_dict() if self._current_plan else None,
            "waiting_reason": self._waiting_reason,
            "blocked_tasks": [bt.to_dict() for bt in self._blocked_tasks.values()],
            "replan_triggers": [rt.to_dict() for rt in self._replan_triggers],
            "metrics_session_subset": dict(self._metrics),
            "replan_count": dict(self._replan_count),
        }
        try:
            self.planner_state_path.parent.mkdir(parents=True, exist_ok=True)
            self.planner_state_path.write_text(
                json.dumps(state_snapshot, indent=2, ensure_ascii=False)
            )
        except Exception as e:
            logger.warning("Planner: failed to save planner_state: %s", e)

    def recompute_needed(self, state: dict[str, Any]) -> bool:
        if not self._current_plan:
            return False

        current_task_id = state.get("current_state", {}).get("current_task", {}).get("task_id")
        if current_task_id and current_task_id != self._current_plan.parent_task_id:
            return True

        return False

    def supersede_current_plan(self, reason: str, trigger: str) -> None:
        if self._current_plan is None:
            return

        trigger_record = ReplanTrigger(
            trigger_id=f"tr_{utcnow()[:19].replace(':', '')}",
            trigger_type=trigger,
            triggered_at=utcnow(),
            affected_plan_id=self._current_plan.plan_id,
            superseded_at=utcnow(),
            replan_strategy="rebuild_from_state",
        )
        self._replan_triggers.append(trigger_record)

        self._current_plan.status = PlanStatus.SUPERSEDED
        for st in self._current_plan.subtasks:
            if st.status in (SubtaskStatus.PLANNED, SubtaskStatus.READY, SubtaskStatus.IN_PROGRESS):
                st.status = SubtaskStatus.SUPERSEDED

        task_id = self._current_plan.parent_task_id
        replan_count = self._replan_count.get(task_id, 0) + 1
        self._replan_count[task_id] = replan_count

        if replan_count >= MAX_REPLANS_PER_TASK:
            self._update_task_status(task_id, TaskStatus.CANCELLED.value,
                                      f"Replan exhausted ({replan_count}): {reason}")
        else:
            self._update_task_status(task_id, TaskStatus.PLANNED.value,
                                      f"Superseded: {reason} (replan {replan_count})")

        self._metrics["replans"] += 1
        logger.info("Planner: plan %s superseded: %s (trigger=%s, replan=%d)",
                     self._current_plan.plan_id, reason, trigger, replan_count)
        self._current_plan = None

    def get_metrics(self) -> dict[str, Any]:
        return dict(self._metrics)

    @staticmethod
    def _all_subtasks_completed(plan: ExecutionPlan) -> bool:
        return all(st.status == SubtaskStatus.COMPLETED for st in plan.subtasks) if plan.subtasks else False

    @staticmethod
    def _any_subtask_failed(plan: ExecutionPlan) -> bool:
        return any(st.status == SubtaskStatus.FAILED for st in plan.subtasks)
