from __future__ import annotations

import hashlib
import logging
import re
from collections import deque
from datetime import datetime, timezone
from typing import Any, Optional, TYPE_CHECKING
from framework.decision_engine.models import (
    Candidate, CandidateAnnotation, GateResults, SourcePool, DecisionResult,
)
from framework.decision_engine.priority import PriorityModel
from framework.decision_engine.strategies import BaseStrategy, get_strategy
from framework.decision_engine.confidence import ConfidenceEngine

if TYPE_CHECKING:
    from framework.target_manager.manager import TargetManager

logger = logging.getLogger(__name__)

class TaskSelector:
    def __init__(
        self,
        priority_model: PriorityModel | None = None,
        confidence_model: ConfidenceEngine | None = None,
        strategy: BaseStrategy | None = None,
        target_manager: Optional[TargetManager] = None,
    ):
        self.priority = priority_model or PriorityModel()
        self.confidence = confidence_model or ConfidenceEngine()
        self.strategy = strategy or get_strategy("deterministic")
        self.target_manager = target_manager
        self._signature_history: set[str] = set()
        self._selection_history: deque[str] = deque(maxlen=5)
        self._session_prefix: str = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")

    def _task_id(self, suffix: str) -> str:
        return f"{self._session_prefix}_{suffix}"

    async def select(self, state: dict[str, Any], signatures: set[str] | None = None) -> DecisionResult:
        self._signature_history = signatures or set()

        candidates = self._form_candidates(state)
        logger.info("[TRACE] Selector.select: formed %d raw candidates", len(candidates))

        annotated = [self._annotate(c, state) for c in candidates]

        gated: list[Candidate] = []
        rejected_by_gate: dict[str, list[str]] = {}
        for c in annotated:
            c.gate_results = self._run_gates(c, state)
            if c.gate_results.all_pass():
                c.priority_score = self.priority.compute(
                    c.annotation,
                    vulnerability_type=c.annotation.vulnerability_type,
                )
                gated.append(c)
            else:
                failed = [g for g in ["novelty","scope","governance","fatigue","theta"] if getattr(c.gate_results, g) != "pass"]
                rejected_by_gate.setdefault(c.task_id, []).extend(failed)
        logger.info("[TRACE] Selector.select: %d passed gates, rejected=%s", len(gated), rejected_by_gate)

        if not gated:
            logger.info("[TRACE] Selector.select: 0 candidates passed gates — entering fallback chain")
            return await self._run_fallback_chain(state)

        for c in gated:
            if self._is_cycle(c):
                c.priority_score *= 0.5

        gated = [c for c in gated if c.priority_score > 0]

        if not gated:
            return await self._run_fallback_chain(state)

        result = await self.strategy.select(gated, self.priority)

        if not result.is_idle and result.candidate:
            self._selection_history.append(result.candidate.task_id)
            sig = result.candidate.signature or self._make_signature(result.candidate)
            self._signature_history.add(sig)

        return result

    def _form_candidates(self, state: dict[str, Any]) -> list[Candidate]:
        candidates: list[Candidate] = []
        seen_task_ids: set[str] = set()

        if not self.target_manager:
            logger.warning("[TRACE] Selector._form_candidates: NO target_manager — returning empty")
            return []

        # Fetch all available targets from TargetManager
        targets = self.target_manager.get_all_targets()
        target_statuses = {tid: str(t.status) for tid, t in targets.items()}
        logger.info("[TRACE] Selector._form_candidates: %d total targets, statuses=%s", len(targets), target_statuses)
        available_targets = [t for t in targets.values() if t.status in ("NEW", "QUEUED")]
        if not available_targets:
            completed = [t for t in targets.values() if str(t.status) in ("COMPLETED", "TargetState.COMPLETED", "EXHAUSTED", "TargetState.EXHAUSTED")]
            if completed:
                logger.info("[TRACE] Selector._form_candidates: all targets completed — reactivating %d for re-scan", len(completed))
                for t in completed:
                    try:
                        self.target_manager.enqueue_by_id(t.target_id, reason="Reactivated for deeper analysis")
                    except Exception:
                        pass
                targets = self.target_manager.get_all_targets()
                available_targets = [t for t in targets.values() if t.status in ("NEW", "QUEUED")]
        logger.info("[TRACE] Selector._form_candidates: %d available (NEW/QUEUED/SCANNING)", len(available_targets))
        
        # Get deferred and completed/failed task IDs
        excluded_task_ids = set()
        task_queue_state = state.get("task_queue", {})
        queue_raw = task_queue_state.get("queue", {})
        queue_structure = queue_raw.get("structure", []) if isinstance(queue_raw, dict) else (queue_raw if isinstance(queue_raw, list) else [])
        for t in queue_structure:
            status = t.get("status", {}).get("current")
            if status in ("DEFERRED", "COMPLETED", "FAILED", "CANCELLED"):
                excluded_task_ids.add(t.get("identity", {}).get("task_id"))


        for target in available_targets:
            # 1. Hypothesis-based candidates for this target
            hypotheses = (state.get("hypothesis_state", {})
                          .get("_hg_hypotheses", {}))
            target_hyps = [
                (hid, hyp) for hid, hyp in hypotheses.items()
                if hyp.get("target", "") == target.domain
                and hyp.get("status", "pending") in ("pending", "suspicion", "tested")
            ]
            
            for hid, hyp in target_hyps:
                task_id = self._task_id(f"hyp_{hid}")
                if task_id not in seen_task_ids and task_id not in excluded_task_ids:
                    seen_task_ids.add(task_id)
                    candidates.append(Candidate(
                        task_id=task_id,
                        source_pool=SourcePool.HYPOTHESIS,
                        description=f"Validate hypothesis {hid} on {target.domain}",
                        hypothesis_id=hid,
                        asset_id=target.target_id,
                    ))
            
            # 2. Surface discovery candidates for this target
            # We use the target's current state and technology stack
            # (Simplified: if it's in NEW/QUEUED, we assume it needs some surface work)
            
            # surface_gap: expand surface
            task_id_gap = self._task_id(f"surface_{target.target_id}")
            if task_id_gap not in seen_task_ids and task_id_gap not in excluded_task_ids:
                seen_task_ids.add(task_id_gap)
                candidates.append(Candidate(
                    task_id=task_id_gap,
                    source_pool=SourcePool.SURFACE_GAP,
                    description=f"Expand surface for target {target.target_id}",
                    asset_id=target.target_id,
                ))
            
            # surface_analysis: analyze surface
            task_id_analysis = self._task_id(f"analysis_{target.target_id}")
            if task_id_analysis not in seen_task_ids and task_id_analysis not in excluded_task_ids:
                seen_task_ids.add(task_id_analysis)
                candidates.append(Candidate(
                    task_id=task_id_analysis,
                    source_pool=SourcePool.SURFACE_ANALYSIS,
                    description=f"Analyze surface for target {target.target_id}",
                    asset_id=target.target_id,
                ))

        return candidates

    def _annotate(self, candidate: Candidate, state: dict[str, Any]) -> Candidate:
        ann = CandidateAnnotation()
        if candidate.source_pool == SourcePool.HYPOTHESIS and candidate.hypothesis_id:
            hypotheses = (state.get("hypothesis_state", {})
                          .get("_hg_hypotheses", {}))
            hyp = hypotheses.get(candidate.hypothesis_id, {})
            ann.vulnerability_type = hyp.get("vulnerability_type", "")
            ann.expected_value = "moderate"
            conf = hyp.get("confidence", 0.5)
            if isinstance(conf, (int, float)):
                if conf >= 0.8:
                    ann.confidence = "high"
                elif conf >= 0.5:
                    ann.confidence = "moderate"
                elif conf >= 0.25:
                    ann.confidence = "low"
                else:
                    ann.confidence = "very_low"
            else:
                ann.confidence = "low"
            ann.novelty = "incremental"
            candidate.advisor_reasoning = hyp.get("advisor_reasoning")
            candidate.advisor_confidence = hyp.get("advisor_confidence")
            candidate.recommended_action = hyp.get("recommended_action")
            candidate.evidence_used = hyp.get("evidence_used", [])
        elif candidate.source_pool in (SourcePool.SURFACE_GAP, SourcePool.SURFACE_ANALYSIS):
            ann.expected_value = "moderate"
            ann.confidence = "moderate"
            ann.novelty = "high"
        elif candidate.source_pool == SourcePool.APPROVAL_RESUME:
            ann.expected_value = "high"
            ann.confidence = "high"
            ann.novelty = "incremental"
        elif candidate.source_pool == SourcePool.FALLBACK:
            ann.expected_value = "low"
            ann.confidence = "low"
            ann.novelty = "incremental"
        ann.scope_confidence = "explicit_match"
        ann.cost = "medium"
        ann.time = "medium"
        ann.token_usage = "medium"
        risk = "low"
        if ann.scope_confidence in ("ambiguous", "unmatched"):
            risk = "high"
        ann.risk = risk

        # URL path business value heuristics
        target = candidate.description or ""
        url_match = re.search(r'https?://[^/\s]+(/[^\s]*)', target)
        if url_match:
            path = url_match.group(1).lower()
            biz_value = self._estimate_business_value(path)
            if biz_value:
                ann.expected_value = biz_value

        # KnowledgeBase: check for historical finding data
        if candidate.hypothesis_id:
            try:
                from framework.knowledge.base import KnowledgeBase
                kb = KnowledgeBase.get_instance()
                similar = kb.search_findings(candidate.hypothesis_id, top_k=1)
                if similar:
                    _, score = similar[0]
                    if score > 0.8:
                        ann.confidence = "high"
                    elif score > 0.5:
                        ann.confidence = "moderate"
            except Exception:
                pass

        candidate.annotation = ann
        candidate.signature = self._make_signature(candidate)
        return candidate

    @staticmethod
    def _estimate_business_value(path: str) -> str | None:
        high_value = re.compile(
            r'/(admin|wallet|payment|withdraw|transfer|balance|'
            r'payout|invoice|subscription|billing|donate|checkout|'
            r'refund|cancel|order|purchase|transaction)\b',
            re.IGNORECASE,
        )
        mod_high = re.compile(
            r'/(api|v[12]|graphql|settings|profile|account|'
            r'user|notification|security|password|email|phone|'
            r'address|shipping|billing|preference)\b',
            re.IGNORECASE,
        )
        moderate = re.compile(
            r'/(search|list|view|item|product|category|upload|'
            r'download|export|import|config|role|permission)\b',
            re.IGNORECASE,
        )
        if high_value.search(path):
            return "very_high"
        if mod_high.search(path):
            return "high"
        if moderate.search(path):
            return "moderate"
        return None

    def _run_gates(self, candidate: Candidate, state: dict[str, Any]) -> GateResults:
        gates = GateResults()
        gates.novelty = self._check_novelty_gate(candidate)
        if gates.novelty != "pass":
            return gates
        gates.scope = self._check_scope_gate(candidate)
        if gates.scope != "pass":
            return gates
        gates.governance = self._check_governance_gate(candidate, state)
        if gates.governance != "pass":
            return gates
        gates.fatigue = self._check_fatigue_gate(candidate, state)
        if gates.fatigue == "pass":
            gates.theta = self._check_theta_gate(candidate)
        return gates

    def _check_novelty_gate(self, candidate: Candidate) -> str:
        if candidate.annotation.novelty == "none":
            return "fail: novelty=none"
        if candidate.signature and candidate.signature in self._signature_history:
            return "fail: signature already executed"
        return "pass"

    def _check_scope_gate(self, candidate: Candidate) -> str:
        sc = candidate.annotation.scope_confidence
        if sc in ("ambiguous", "unmatched"):
            return f"fail: scope_confidence={sc}"
        return "pass"

    def _check_governance_gate(self, candidate: Candidate, state: dict[str, Any]) -> str:
        return "pass"

    def _check_fatigue_gate(self, candidate: Candidate, state: dict[str, Any]) -> str:
        fatigue = state.get("current_state", {}).get("fatigue", {})
        counter = fatigue.get("counter", 0) or 0
        threshold = fatigue.get("threshold", 5) or 5
        if counter >= threshold:
            return f"fail: fatigue {counter}/{threshold}"
        return "pass"

    def _check_theta_gate(self, candidate: Candidate) -> str:
        score = self.priority.compute(candidate.annotation)
        if self.priority.passes_theta(score):
            return "pass"
        return f"fail: score {score:.3f} below THETA {self.priority.theta}"

    async def _run_fallback_chain(self, state: dict[str, Any]) -> DecisionResult:
        chain = [
            ("approval_resume_check", self._fallback_approval_resume),
            ("surface_expansion", self._fallback_surface_expansion),
            ("hypothesis_re_evaluation", self._fallback_hypothesis_re_eval),
            ("branch_freeze", self._fallback_branch_freeze),
            ("session_cooldown", self._fallback_session_cooldown),
        ]
        for step_name, step_fn in chain:
            result = await step_fn(state)
            if result is not None:
                logger.info("[TRACE] Selector fallback '%s' SUCCEEDED task_id=%s", step_name, result.task_id)
                return result
            logger.debug("[TRACE] Selector fallback '%s' returned None", step_name)
        logger.info("[TRACE] Selector: ALL fallbacks exhausted")
        return DecisionResult.idle(reason="All fallbacks exhausted", fallback_step="complete")

    async def _fallback_approval_resume(self, state: dict[str, Any]) -> DecisionResult | None:
        current_target = state.get("current_state", {}).get("current_target", {})
        fsm_history = current_target.get("fsm_history", [])
        for entry in fsm_history:
            if isinstance(entry, dict) and entry.get("pending_approval") and entry.get("approved"):
                c = Candidate(
                    task_id=self._task_id(f"resume_{entry.get('asset_id', 'unknown')}"),
                    source_pool=SourcePool.FALLBACK,
                    description="Resume approved action",
                    asset_id=entry.get("asset_id"),
                )
                c.annotation.novelty = "incremental"
                c.gate_results = GateResults(novelty="pass", scope="pass", governance="pass",
                                               fatigue="pass", theta="pass")
                c.priority_score = self.priority.compute(c.annotation)
                return DecisionResult.selected(c)
        return None

    async def _fallback_surface_expansion(self, state: dict[str, Any]) -> DecisionResult | None:
        if not self.target_manager:
            logger.info("[TRACE] _fallback_surface_expansion: no target_manager")
            return None
        targets = self.target_manager.get_all_targets()
        for target in targets.values():
            if target.status in ("NEW", "QUEUED"):
                c = Candidate(
                    task_id=self._task_id(f"expand_{target.target_id}"),
                    source_pool=SourcePool.FALLBACK,
                    description=f"Fallback: expand surface for {target.target_id}",
                    asset_id=target.target_id,
                )
                c.annotation.expected_value = "moderate"
                c.annotation.novelty = "high"
                c.annotation.confidence = "moderate"
                c.gate_results = GateResults(novelty="pass", scope="pass", governance="pass",
                                               fatigue="pass", theta="pass")
                c.priority_score = self.priority.compute(c.annotation)
                if self.priority.passes_theta(c.priority_score):
                    logger.info("[TRACE] _fallback_surface_expansion: found target %s (status=%s)", target.target_id, target.status)
                    return DecisionResult.selected(c)
        statuses = {tid: str(t.status) for tid, t in targets.items()}
        logger.info("[TRACE] _fallback_surface_expansion: no NEW/QUEUED targets found. All target statuses=%s", statuses)
        return None

    async def _fallback_hypothesis_re_eval(self, state: dict[str, Any]) -> DecisionResult | None:
        hypotheses = (state.get("hypothesis_state", {})
                      .get("_hg_hypotheses", {}))
        for hid, hyp in hypotheses.items():
            status = hyp.get("status", "pending")
            if status == "suspicion":
                c = Candidate(
                    task_id=self._task_id(f"reeval_{hid}"),
                    source_pool=SourcePool.FALLBACK,
                    description=f"Re-evaluate hypothesis {hid}",
                    hypothesis_id=hid,
                )
                c.annotation.expected_value = "low"
                c.annotation.novelty = "incremental"
                c.annotation.confidence = "low"
                c.gate_results = GateResults(novelty="pass", scope="pass", governance="pass",
                                               fatigue="pass", theta="pass")
                c.priority_score = self.priority.compute(c.annotation)
                if self.priority.passes_theta(c.priority_score):
                    return DecisionResult.selected(c)
        return None

    async def _fallback_branch_freeze(self, state: dict[str, Any]) -> DecisionResult | None:
        return DecisionResult.idle(
            reason="Branch freeze: all candidates exhausted or below THETA",
            fallback_step="branch_freeze",
        )

    async def _fallback_session_cooldown(self, state: dict[str, Any]) -> DecisionResult | None:
        return DecisionResult.idle(
            reason="Session cooldown: all assets complete or blocked",
            fallback_step="session_cooldown",
        )

    def _is_cycle(self, candidate: Candidate) -> bool:
        return self._selection_history.count(candidate.task_id) >= 2

    @staticmethod
    def _make_signature(candidate: Candidate) -> str:
        raw = f"{candidate.source_pool}:{candidate.asset_id or ''}:{candidate.hypothesis_id or ''}:{candidate.description}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]
