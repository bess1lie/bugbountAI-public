from __future__ import annotations

import logging
from typing import Any

from framework.state_manager.manager import StateManager, Role
from framework.state_manager.models import utcnow
from framework.decision_engine.models import (
    DecisionResult, DecisionRecord,
)
from framework.decision_engine.selector import TaskSelector
from framework.decision_engine.priority import PriorityModel
from framework.decision_engine.confidence import ConfidenceEngine
from framework.decision_engine.strategies import BaseStrategy, get_strategy
from framework.core.llm_client import LLMClient
from framework.decision_engine.confidence import CONFIDENCE_ORDER
from framework.target_manager.manager import TargetManager

logger = logging.getLogger(__name__)


class DecisionEngine:
    def __init__(
        self,
        state_manager: StateManager,
        target_manager: TargetManager,
        selector: TaskSelector | None = None,
        strategy: str | BaseStrategy = "deterministic",
        llm_client: LLMClient | None = None,
        system_prompt: str = "",
    ):
        self.state = state_manager
        self.tm = target_manager

        if isinstance(strategy, str):
            self.strategy = get_strategy(strategy, llm_client, system_prompt=system_prompt)
        else:
            self.strategy = strategy

        self.selector = selector or TaskSelector(
            priority_model=PriorityModel(),
            confidence_model=ConfidenceEngine(),
            strategy=self.strategy,
            target_manager=self.tm,
        )

        self._decision_log: list[DecisionRecord] = []

    async def decide(self) -> DecisionResult:
        self._decision_log = []

        state = self._load_state()

        q1 = self._answer_q1(state)
        self._decision_log.append(q1)

        q2 = self._answer_q2(state)
        self._decision_log.append(q2)

        q3 = self._answer_q3(state)
        self._decision_log.append(q3)

        q4 = self._answer_q4(state)
        self._decision_log.append(q4)

        q5 = self._answer_q5(state)
        self._decision_log.append(q5)

        q6 = self._answer_q6(state)
        self._decision_log.append(q6)

        q7 = self._answer_q7(state)
        self._decision_log.append(q7)

        signatures = self._load_signatures(state)
        result = await self.selector.select(state, signatures=signatures)

        self._record_decision(result, state)
        self._update_state(result, state)
        self._write_audit(result)

        return result

    def _load_state(self) -> dict[str, Any]:
        state: dict[str, Any] = {}
        for fname in ["current_state.json", "research_state.json", "hypothesis_state.json", "task_queue.json"]:
            try:
                state[fname.replace(".json", "")] = self.state.read(fname)
            except Exception as e:
                logger.warning("DecisionEngine: could not read %s: %s", fname, e)
                state[fname.replace(".json", "")] = {}
        return state

    def _load_signatures(self, state: dict[str, Any]) -> set[str]:
        signatures: set[str] = set()
        task_queue = state.get("task_queue", {})
        queue_raw = task_queue.get("queue", {})
        queue_list = queue_raw.get("structure", []) if isinstance(queue_raw, dict) else (queue_raw if isinstance(queue_raw, list) else [])
        for task in queue_list:
            sig = task.get("repeat_control", {}).get("signature")
            if sig:
                signatures.add(sig)
            status = task.get("status", {}).get("current")
            if status in ("COMPLETED", "CANCELLED", "FAILED"):
                continue
        return signatures

    def _answer_q1(self, state: dict[str, Any]) -> DecisionRecord:
        cs = state.get("current_state", {})
        target = cs.get("current_target", {})
        aid = target.get("asset_id")
        fsm = cs.get("workflow_stage", {}).get("program_fsm", "unknown")
        return DecisionRecord(
            question="Q1_what_is_known",
            answer=f"Program FSM={fsm}, current_target= {aid or 'none'}",
            evidence_links=[
                "current_state.workflow_stage.program_fsm",
                "current_state.current_target.asset_id",
            ],
        )

    def _answer_q2(self, state: dict[str, Any]) -> DecisionRecord:
        rs = state.get("research_state", {})
        assets = rs.get("assets", {}).get("structure", {})
        gaps: list[str] = []
        for aid, asset in assets.items():
            fsm = asset.get("fsm_state", "")
            if fsm in ("SURFACE_ANALYSIS", "ENUMERATION", "RECON"):
                coverage = asset.get("verified_surface_ratio") or 0
                if coverage < 1.0:
                    gaps.append(f"asset {aid} coverage={coverage}")
        return DecisionRecord(
            question="Q2_what_is_unknown",
            answer=f"Surface gaps: {', '.join(gaps) if gaps else 'none'}",
            evidence_links=["research_state.assets"],
            decision="surface_expansion" if gaps else "none",
        )

    def _answer_q3(self, state: dict[str, Any]) -> DecisionRecord:
        hs = state.get("hypothesis_state", {})
        hypotheses = hs.get("_hg_hypotheses", {})
        active = [
            hid for hid, h in hypotheses.items()
            if h.get("status", "pending") in ("pending", "suspicion", "tested")
        ]
        return DecisionRecord(
            question="Q3_what_hypotheses_exist",
            answer=f"Active hypotheses: {len(active)}: {', '.join(active[:5])}",
            evidence_links=["hypothesis_state.hypotheses"],
        )

    def _answer_q4(self, state: dict[str, Any]) -> DecisionRecord:
        hs = state.get("hypothesis_state", {})
        hypotheses = hs.get("_hg_hypotheses", {})
        best = None
        best_conf = 0.0
        for hid, h in hypotheses.items():
            status = h.get("status", "pending")
            if status not in ("pending", "suspicion", "tested"):
                continue
            conf = h.get("confidence", 0.0)
            if isinstance(conf, dict):
                conf = 0.5
            try:
                conf_idx = CONFIDENCE_ORDER.index(conf)
            except ValueError:
                conf_idx = 0
            try:
                best_idx = CONFIDENCE_ORDER.index(best_conf)
            except ValueError:
                best_idx = 0
            if conf_idx > best_idx:
                best_conf = conf
                best = hid
        return DecisionRecord(
            question="Q4_most_likely_hypothesis",
            answer=f"Best: {best or 'none'} (confidence={best_conf})",
            evidence_links=["hypothesis_state.hypotheses.{id}.confidence.level"],
        )

    def _answer_q5(self, state: dict[str, Any]) -> DecisionRecord:
        return DecisionRecord(
            question="Q5_maximum_novelty",
            answer="Delegated to TaskSelector novelty gate",
            decision="novelty_gate",
        )

    def _answer_q6(self, state: dict[str, Any]) -> DecisionRecord:
        return DecisionRecord(
            question="Q6_minimum_risk",
            answer="Delegated to TaskSelector scope+governance gates",
            decision="risk_gate",
        )

    def _answer_q7(self, state: dict[str, Any]) -> DecisionRecord:
        return DecisionRecord(
            question="Q7_human_confirmation",
            answer="Delegated to TaskSelector governance gate",
            decision="governance_gate",
        )

    def _record_decision(self, result: DecisionResult, state: dict[str, Any]) -> None:
        record = DecisionRecord(
            question="final_selection",
            answer=result.task_id or "idle",
            evidence_links=[],
            decision=result.task_id or "idle",
            rationale=result.idle_reason if result.is_idle else f"Selected from {result.source_pool or 'unknown'}",
        )
        self._decision_log.append(record)

    def _update_state(self, result: DecisionResult, state: dict[str, Any]) -> None:
        try:
            current = self.state.read("current_state.json")

            if result.is_idle:
                current["current_task"] = current.get("current_task") or {}
                current["current_task"]["task_id"] = None
                current["current_task"]["source_pool"] = None
                current["current_task"]["selected_at"] = utcnow()
                current["current_task"]["priority_snapshot"] = None
                current["selected_action"] = current.get("selected_action") or {}
                current["selected_action"]["ready_for_execution"] = False
                self.state.write("current_state.json", current, Role.PLANNER,
                                  reason=f"Idle: {result.idle_reason[:200]}")
                return

            if result.candidate:
                c = result.candidate
                current["current_task"] = {
                    "task_id": c.task_id,
                    "source_pool": c.source_pool,
                    "selected_at": utcnow(),
                    "priority_snapshot": c.priority_score,
                    "gate_results": c.gate_results.to_dict() if c.gate_results else {},
                    "hypothesis_link": c.hypothesis_id,
                }

                task_queue = self.state.read("task_queue.json")
                queue = task_queue.get("queue", {})
                if isinstance(queue, dict):
                    structure = queue.get("structure", [])
                else:
                    structure = queue if isinstance(queue, list) else []

                structure.append({
                    "identity": {"task_id": c.task_id, "created_at": utcnow(), "created_by_role": "Planner"},
                    "priority": {"composite_priority": c.priority_score, "priority_computed_at": utcnow()},
                    "source": {"source_pool": c.source_pool, "hypothesis_id": c.hypothesis_id},
                    "links": {"asset_id": c.asset_id},
                    "signature": c.signature,
                    "status": {"current": "CANDIDATE", "entered_at": utcnow()},
                })
                if isinstance(queue, dict):
                    task_queue.setdefault("queue", {})["structure"] = structure
                    task_queue["revision"] = (task_queue.get("revision", 0) or 0) + 1
                self.state.write("task_queue.json", task_queue, Role.PLANNER,
                                  reason=f"Task {c.task_id} added from {c.source_pool}")

                self.state.write("current_state.json", current, Role.PLANNER,
                                  reason=f"Selected task {c.task_id} from {c.source_pool} (score={c.priority_score:.3f})")
        except Exception as e:
            logger.error("DecisionEngine: failed to update state: %s", e)

    def _write_audit(self, result: DecisionResult) -> None:
        try:
            from framework.state_manager.models import AuditEntry, ChangeType
            entry = AuditEntry(
                ts=utcnow(),
                revision=0,
                changed_by_role=Role.PLANNER.value,
                file="<decision>",
                field_path="current_task.task_id",
                change_type=ChangeType.SET.value,
                prev_value_ref=None,
                new_value_ref=result.task_id or "idle",
                reason=result.idle_reason or f"Selected {result.task_id} from {result.source_pool}",
                evidence_link=f"decision_log: {len(self._decision_log)} records",
            )
            self.state._append_audit(entry)
        except Exception as e:
            logger.warning("DecisionEngine: audit write failed: %s", e)

    def get_decision_log(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._decision_log]
