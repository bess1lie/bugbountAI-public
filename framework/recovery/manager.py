"""RecoveryManager — deterministic 16-step boot sequence.

All canonical state writes are delegated to StateManager when one is supplied;
the direct write path exists only for standalone/legacy construction and is
kept inside :meth:`_write_state`.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from framework.paths import (
    get_action_policy_path,
    get_data_home,
    get_planner_state_path,
    get_scope_path,
)

logger = logging.getLogger(__name__)

STATE_FILES = (
    "current_state.json",
    "research_state.json",
    "hypothesis_state.json",
    "task_queue.json",
)


class RecoveryStatus(str, Enum):
    SUCCESS = "SUCCESS"
    HALT = "HALT"
    BOOT_IMPOSSIBLE = "BOOT_IMPOSSIBLE"


class RecoveryFailureClass(str, Enum):
    NONE = "none"
    MISSING_DIRECTORY = "missing_directory"
    MISSING_STATE_FILE = "missing_state_file"
    INVALID_SCOPE = "invalid_scope"
    INVALID_GOVERNANCE = "invalid_governance"
    INVALID_STATE = "invalid_state"


@dataclass
class RecoveryResult:
    status: RecoveryStatus = RecoveryStatus.SUCCESS
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    manual_attention_required: bool = False
    failure_class: RecoveryFailureClass = RecoveryFailureClass.NONE
    steps_completed: list[str] = field(default_factory=list)
    recovery_actions: list[str] = field(default_factory=list)
    resume_brief: dict[str, Any] | None = None
    checkpoint_restored: bool = False
    checkpoint_id: str | None = None
    boot_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "manual_attention_required": self.manual_attention_required,
            "failure_class": self.failure_class.value,
            "steps_completed": list(self.steps_completed),
            "recovery_actions": list(self.recovery_actions),
            "resume_brief": self.resume_brief,
            "checkpoint_restored": self.checkpoint_restored,
            "checkpoint_id": self.checkpoint_id,
            "boot_id": self.boot_id,
        }


def _write_json_file(path: Path, data: Any) -> None:
    """Atomic JSON write for subsystem-internal recovery artifacts."""

    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.with_name(f".{path.name}.staging.tmp")
    staging.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    os.replace(staging, path)


class RecoveryManager:
    def __init__(
        self,
        base_dir: str | Path | None = None,
        state_dir: str | Path | None = None,
        governance_dir: str | Path | None = None,
        planner_dir: str | Path | None = None,
        logs_dir: str | Path | None = None,
        recovery_dir: str | Path | None = None,
        state_manager: Any | None = None,
        target_manager: Any | None = None,
        **_kwargs: Any,
    ) -> None:
        if base_dir is not None:
            base = Path(base_dir)
        elif state_dir is not None and Path(state_dir).is_absolute():
            base = Path(state_dir).parent
        else:
            base = get_data_home()
        self.base_dir = base

        def resolve(value: str | Path | None, default: str) -> Path:
            if value is None:
                return base / default
            path = Path(value)
            return path if path.is_absolute() else base / path

        self.state_dir = resolve(state_dir, "state_manager")
        self.governance_dir = resolve(governance_dir, "governance")
        self.planner_dir = resolve(planner_dir, "planner")
        self.logs_dir = resolve(logs_dir, "logs")
        self.recovery_dir = resolve(recovery_dir, "recovery")

        self._governance_explicit = governance_dir is not None
        self._planner_explicit = planner_dir is not None

        # Canonical file locations come from paths.py. When a caller supplies an
        # explicit base/dir (tests, isolated runs), keep the file *names* from
        # those helpers but resolve them inside the caller's directory tree.
        canonical_layout = all(
            value is None
            for value in (base_dir, state_dir, governance_dir, planner_dir, logs_dir, recovery_dir)
        )
        self.scope_path = get_scope_path() if canonical_layout else self.governance_dir / get_scope_path().name
        self.action_policy_path = (
            get_action_policy_path()
            if canonical_layout
            else self.governance_dir / get_action_policy_path().name
        )
        self.planner_state_path = (
            get_planner_state_path()
            if canonical_layout
            else self.planner_dir / get_planner_state_path().name
        )

        self.sm = state_manager
        self.state_manager = state_manager
        self.target_manager = target_manager
        self.scope_lost = False
        self.recovery_actions: list[str] = []
        self.boot_id = (
            "boot_"
            + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
            + "_" + uuid.uuid4().hex[:8]
        )

    # ── State access (all writes funnel through _write_state) ──────────────

    def _read_state(self, file_name: str) -> Any | None:
        if self.sm is not None:
            try:
                return self.sm.read(file_name)
            except Exception:
                return None
        try:
            return json.loads((self.state_dir / file_name).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return None

    def _write_state(self, file_name: str, data: Any, reason: str = "") -> None:
        if self.sm is not None:
            self.sm.write(file_name, data, "Recovery", reason=reason, skip_invariants=True)
            return
        target = self.state_dir / file_name
        target.parent.mkdir(parents=True, exist_ok=True)
        staging = target.parent / f".{target.name}.staging.tmp"
        staging.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        os.replace(staging, target)

    # ── Boot sequence ──────────────────────────────────────────────────────

    def boot(self) -> RecoveryResult:
        result = RecoveryResult(boot_id=self.boot_id)
        try:
            self._step_1_check_directories(result)
            if result.status != RecoveryStatus.SUCCESS:
                return self._finish(result)

            self._step_2_check_governance(result)
            if result.status != RecoveryStatus.SUCCESS:
                return self._finish(result)

            self._step_3_check_scope(result)
            self._step_4_check_version(result)
            self._step_5_check_revision(result)
            self._step_6_check_audit_trail(result)
            self._step_7_check_checkpoint(result)
            self._step_8_check_planner(result)
            self._step_9_check_task_queue(result)
            self._step_10_check_hypotheses(result)
            self._step_11_check_incomplete_actions(result)
            self._step_12_check_sticky_alerts(result)
            self._step_13_determine_consistent_state(result)
            self._step_14_form_resume_brief(result)
            self._step_15_hand_control(result)
            self._step_16_recover_targets(result)
        except Exception as exc:  # never crash the boot path
            logger.exception("Recovery boot failed: %s", exc)
            result.status = RecoveryStatus.HALT
            result.errors.append(f"unexpected recovery error: {exc}")
            result.failure_class = RecoveryFailureClass.INVALID_STATE
        return self._finish(result)

    def _halt(self, result: RecoveryResult, message: str,
              failure_class: RecoveryFailureClass,
              status: RecoveryStatus = RecoveryStatus.HALT) -> None:
        result.status = status
        result.errors.append(message)
        result.failure_class = failure_class

    def _step_1_check_directories(self, result: RecoveryResult) -> None:
        if not self.state_dir.is_dir():
            self._halt(result, f"missing state directory: {self.state_dir}",
                       RecoveryFailureClass.MISSING_DIRECTORY)
            return
        if self._governance_explicit and not self.governance_dir.is_dir():
            self._halt(result, f"missing governance directory: {self.governance_dir}",
                       RecoveryFailureClass.MISSING_DIRECTORY)
            return
        missing = [name for name in STATE_FILES if not (self.state_dir / name).is_file()]
        if missing and self.sm is None:
            self._halt(result, f"missing state file(s): {', '.join(missing)}",
                       RecoveryFailureClass.MISSING_STATE_FILE)
            return
        # When an injected manager is present it may keep files elsewhere;
        # trust it and rely on the later read checks instead.
        missing_for_manager = [
            name for name in STATE_FILES if self.sm is not None and self._read_state(name) is None
        ]
        if missing_for_manager:
            self._halt(result, f"missing state file(s): {', '.join(missing_for_manager)}",
                       RecoveryFailureClass.MISSING_STATE_FILE)
            return
        result.steps_completed.append("step_1_check_directories")

    def _step_2_check_governance(self, result: RecoveryResult) -> None:
        scope_path = self.scope_path
        policy_path = self.action_policy_path

        if not self._governance_explicit and not scope_path.is_file():
            result.steps_completed.append("step_2_check_governance")
            return

        if not scope_path.is_file():
            self._halt(result, f"scope file missing: {scope_path}",
                       RecoveryFailureClass.INVALID_SCOPE, RecoveryStatus.BOOT_IMPOSSIBLE)
            return
        try:
            scope = json.loads(scope_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            self._halt(result, f"invalid scope JSON: {exc}", RecoveryFailureClass.INVALID_SCOPE)
            return
        self.scope_file = scope

        if policy_path.is_file():
            try:
                policy = json.loads(policy_path.read_text(encoding="utf-8"))
                if not isinstance(policy, dict) or policy.get("default") != "deny":
                    raise ValueError(f"{policy_path.name} default must be 'deny'")
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                self._halt(result, f"invalid governance policy: {exc}",
                           RecoveryFailureClass.INVALID_GOVERNANCE)
                return
        result.steps_completed.append("step_2_check_governance")

    def _step_3_check_scope(self, result: RecoveryResult) -> None:
        scope = getattr(self, "scope_file", None)
        validity = scope.get("validity") if isinstance(scope, dict) else None
        self.scope_lost = bool(
            isinstance(validity, dict) and validity.get("status") == "SCOPE_LOST"
        )
        if self.scope_lost:
            current = self._read_state("current_state.json")
            if not isinstance(current, dict):
                current = {}
            current.setdefault("alerts", {})["scope_lost"] = True
            current.setdefault("workflow_stage", {})["program_fsm"] = "SCOPE_LOST"
            self._write_state("current_state.json", current, "recovery: scope lost detected")
            self.recovery_actions.append("scope_lost_alert_set")
        result.steps_completed.append("step_3_check_scope")

    def _step_4_check_version(self, result: RecoveryResult) -> None:
        for name in STATE_FILES:
            data = self._read_state(name)
            if isinstance(data, dict) and not data.get("schema_version"):
                data["schema_version"] = "1-structural"
                self._write_state(name, data, "recovery: restore schema_version")
                self.recovery_actions.append(f"schema_version_fixed:{name}")
        result.steps_completed.append("step_4_check_version")

    def _step_5_check_revision(self, result: RecoveryResult) -> None:
        for name in STATE_FILES:
            data = self._read_state(name)
            if not isinstance(data, dict):
                continue
            revision = data.get("revision")
            if not isinstance(revision, int) or isinstance(revision, bool) or revision < 0:
                data["revision"] = 0
                self._write_state(name, data, "recovery: repair revision")
                self.recovery_actions.append(f"revision_fixed:{name}")
        result.steps_completed.append("step_5_check_revision")

    def _step_6_check_audit_trail(self, result: RecoveryResult) -> None:
        audit_path = Path(getattr(self.sm, "audit_log", self.logs_dir / "audit_log"))
        try:
            lines = audit_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            lines = []
        for line in lines:
            if not line.strip():
                continue
            try:
                json.loads(line)
            except (json.JSONDecodeError, ValueError):
                result.warnings.append("malformed audit log line ignored")
        result.steps_completed.append("step_6_check_audit_trail")

    def _step_7_check_checkpoint(self, result: RecoveryResult) -> None:
        try:
            from framework.state_manager.checkpoint import restore_checkpoint
            checkpoint = restore_checkpoint(self.state_dir, state_manager=self.sm)
        except Exception as exc:
            result.warnings.append(f"checkpoint restore failed: {exc}")
            checkpoint = None
        if checkpoint is not None:
            result.checkpoint_restored = True
            result.checkpoint_id = checkpoint.get("checkpoint_id")
            self.recovery_actions.append("checkpoint_restored")
        result.steps_completed.append("step_7_check_checkpoint")

    def _step_8_check_planner(self, result: RecoveryResult) -> None:
        if not self._planner_explicit and not self.planner_dir.is_dir():
            result.steps_completed.append("step_8_check_planner")
            return
        planner_state = self.planner_state_path
        if planner_state.is_file():
            try:
                parsed = json.loads(planner_state.read_text(encoding="utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("planner state is not an object")
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
                rebuilt = {
                    "schema_version": "1-structural",
                    "revision": 0,
                    "current_plan": None,
                    "last_plan_id": None,
                    "waiting_reason": {"state": "recovery_rebuild"},
                    "blocked_tasks": {},
                    "replan_triggers": [],
                    "metrics": {},
                }
                _write_json_file(planner_state, rebuilt)
                self.recovery_actions.append("planner_state_rebuilt")
        result.steps_completed.append("step_8_check_planner")

    def _step_9_check_task_queue(self, result: RecoveryResult) -> None:
        queue_state = self._read_state("task_queue.json")
        if not isinstance(queue_state, dict):
            result.steps_completed.append("step_9_check_task_queue")
            return
        queue = queue_state.get("queue")
        structure = queue.get("structure") if isinstance(queue, dict) else None
        changed = False
        if isinstance(structure, list):
            for task in structure:
                status = task.get("status") if isinstance(task, dict) else None
                if isinstance(status, dict) and status.get("current") in ("IN_PROGRESS", "RUNNING"):
                    status["current"] = "BLOCKED"
                    status["blocked_reason"] = "recovery_checkpoint_restore"
                    changed = True
        if changed:
            self._write_state("task_queue.json", queue_state, "recovery: block stale tasks")
            self.recovery_actions.append("incomplete_tasks_blocked")
        result.steps_completed.append("step_9_check_task_queue")

    def _step_10_check_hypotheses(self, result: RecoveryResult) -> None:
        state = self._read_state("hypothesis_state.json")
        if isinstance(state, dict):
            hypotheses = state.get("_hg_hypotheses")
            if isinstance(hypotheses, dict):
                for hypothesis in hypotheses.values():
                    if not isinstance(hypothesis, dict):
                        continue
                    status = hypothesis.get("status")
                    if isinstance(status, dict) and not status.get("current"):
                        status["current"] = "PROPOSED"
        result.steps_completed.append("step_10_check_hypotheses")

    def _step_11_check_incomplete_actions(self, result: RecoveryResult) -> None:
        # Stale IN_PROGRESS tasks were already handled in step 9.
        result.steps_completed.append("step_11_check_incomplete_actions")

    def _step_12_check_sticky_alerts(self, result: RecoveryResult) -> None:
        if self.scope_lost:
            current = self._read_state("current_state.json")
            if isinstance(current, dict):
                current.setdefault("alerts", {})["scope_lost"] = True
                workflow = current.setdefault("workflow_stage", {})
                if isinstance(workflow, dict):
                    workflow["program_fsm"] = "SCOPE_LOST"
                self._write_state("current_state.json", current, "recovery: sticky alert sync")
        result.steps_completed.append("step_12_check_sticky_alerts")

    def _step_13_determine_consistent_state(self, result: RecoveryResult) -> None:
        for name in STATE_FILES:
            if self._read_state(name) is None:
                result.warnings.append(f"state file unreadable after repair: {name}")
        result.steps_completed.append("step_13_determine_consistent_state")

    def _step_14_form_resume_brief(self, result: RecoveryResult) -> None:
        current = self._read_state("current_state.json")
        if not isinstance(current, dict):
            current = {}
        workflow = current.get("workflow_stage")
        program_fsm = workflow.get("program_fsm") if isinstance(workflow, dict) else None
        brief: dict[str, Any] = {
            "boot_id": self.boot_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "program_fsm": program_fsm,
            "alerts": current.get("alerts", {}),
            "recovery_actions": list(self.recovery_actions),
            "errors": list(result.errors),
            "warnings": list(result.warnings),
            "checkpoint_restored": bool(result.checkpoint_restored),
            "checkpoint_id": result.checkpoint_id,
            "steps_completed": list(result.steps_completed),
        }
        result.resume_brief = brief
        try:
            _write_json_file(self.recovery_dir / "last_resume_brief.json", brief)
        except OSError as exc:
            result.warnings.append(f"resume brief not written: {exc}")
        result.steps_completed.append("step_14_form_resume_brief")

    def _step_15_hand_control(self, result: RecoveryResult) -> None:
        current = self._read_state("current_state.json")
        if not isinstance(current, dict):
            current = {}
        session_context = current.get("session_context")
        if not isinstance(session_context, dict):
            session_context = {}
        session_context["session_id"] = self.boot_id
        current["session_context"] = session_context
        pending_action = current.get("pending_action")
        if not isinstance(pending_action, dict):
            pending_action = {}
        pending_action["action_id"] = "recovery_resume"
        current["pending_action"] = pending_action
        self._write_state("current_state.json", current, "recovery: hand control to planner")
        result.steps_completed.append("step_15_hand_control")

    def _step_16_recover_targets(self, result: RecoveryResult) -> None:
        # Target lifecycle recovery remains owned by TargetManager; boot only
        # records that the hand-off point was reached.
        result.steps_completed.append("step_16_recover_targets")

    def _finish(self, result: RecoveryResult) -> RecoveryResult:
        result.manual_attention_required = result.status != RecoveryStatus.SUCCESS
        if result.resume_brief is None:
            result.resume_brief = {
                "boot_id": self.boot_id,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "program_fsm": None,
                "alerts": {},
                "recovery_actions": list(self.recovery_actions),
                "errors": list(result.errors),
                "warnings": list(result.warnings),
                "checkpoint_restored": bool(result.checkpoint_restored),
                "checkpoint_id": result.checkpoint_id,
                "steps_completed": list(result.steps_completed),
            }
            try:
                _write_json_file(self.recovery_dir / "last_resume_brief.json", result.resume_brief)
            except OSError:
                pass
        return result
