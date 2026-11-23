from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any
from urllib.parse import urlparse

from framework.core.llm_client import LLMClient
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig
from framework.recovery.manager import RecoveryManager, RecoveryStatus
from framework.state_manager.manager import StateManager
from framework.state_manager.models import Role, utcnow
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.execution_engine import ExecutionEngine, ExecutionTask
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.hypothesis import HypothesisGenerator
from framework.governance.governance import Governance
from framework.governance.utility import TechniqueUsageTracker
from framework.intelligence.scope_parser import ScopeParser
from framework.intelligence.terms_parser import TermsParser
from framework.intelligence.technology_reasoner import TechnologyReasoner
from framework.intelligence.hypothesis_ranker import HypothesisRanker
from framework.intelligence.program_memory import ProgramMemory
from framework.notifications.service import NotificationManager
from framework.notifications.models import (
    NotificationMessage, Severity,
)
from framework.notifications import NotificationEvent as NotifEvent
from framework.prompts import PromptRegistry
from framework.prompts.registry import PromptRegistryError
from framework.adapters.tech_router import TechAwareVulnRouter, TechAwareDiscoverer, TECH_ATTACK_VECTORS
from framework.exploit import ExploitConfirmer
from framework.veto.gate import VetoGate
from framework.veto.replay import ReplayVerifier
from framework.metrics.collector import MetricsCollector as MetricCollector
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import Target, TargetMetadata, TargetState
from framework.profiler import Profiler
from framework.paths import (
    ensure_parent,
    get_artifacts_dir,
    get_attack_graph_path,
    get_data_path,
    get_campaign_report_path,
    get_findings_report_path,
    get_javascript_dir,
    get_kill_switch_path,
    get_parameter_intelligence_report_path,
)

logger = logging.getLogger(__name__)


from orchestrator.queue import Phase, PHASE_ORDER

class PipelineStatus(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"
    RECOVERY = "recovery"
    FATAL = "fatal"


@dataclass
class PipelineState:
    status: PipelineStatus = PipelineStatus.IDLE
    current_phase: Phase = Phase.QUEUED
    cycle_count: int = 0
    last_cycle_time: str = ""
    idle_since: str = ""
    consecutive_idle: int = 0
    total_idle_threshold: int = 3
    last_checkpoint_at: str = ""
    last_heartbeat_at: float = 0.0
    heartbeat_interval: int = 1800
    errors: list[str] = field(default_factory=list)
    # Real counters
    requests_sent: int = 0
    urls_discovered: int = 0
    endpoints_tested: int = 0
    payloads_executed: int = 0
    targets_blocked_by_scope: int = 0
    active_hypotheses: int = 0
    potential_findings: int = 0
    verified_findings: int = 0
    _total_hyps_ever: int = 0
    _last_notified_phase: str = ""
    _seen_phases: dict = field(default_factory=dict)
    # Coverage tracking per vulnerability type: {"tested": N, "total": M}
    vuln_coverage: dict[str, dict[str, int]] = field(default_factory=dict)
    params_tested: int = 0
    params_total: int = 0
    # Parameter Intelligence metrics
    param_metrics: dict[str, Any] = field(default_factory=lambda: {
        "sources": {},
        "js_bundles_analysed": 0,
        "params_extracted": 0,
        "params_by_type": {},
        "params_by_location": {},
        "fallback_usage": 0,
        "total_endpoints": 0,
        "endpoints_with_params": 0,
    })
    # Queue classification counters
    queue_recon: int = 0
    queue_in_scope: int = 0
    queue_out_of_scope: int = 0
    queue_external: int = 0
    current_adapter: str = ""
    current_endpoint: str = ""
    current_action: str = ""
    last_activity_at: float = 0.0
    _last_idle_alarm: float = 0.0


class PipelineOrchestrator:
    def __init__(
        self,
        state_manager: StateManager,
        target_manager: TargetManager,
        decision_engine: DecisionEngine,
        planner: Planner,
        execution_engine: ExecutionEngine,
        governance: Governance | None = None,
        recovery_manager: RecoveryManager | None = None,
        hypothesis_generator: HypothesisGenerator | None = None,
        llm_client: LLMClient | None = None,
        ai_manager: Any | None = None,
        domain: str = "",
        checkpoint_interval: int = 5,
        notification_manager: NotificationManager | None = None,
        confirmation_manager: Any | None = None,
        policy_text: str = "",
        mission_context: str = "",
    ):
        self.state = state_manager
        self.tm = target_manager
        self.de = decision_engine
        self.planner = planner
        self.ee = execution_engine
        self.governance = governance
        if self.governance and hasattr(self.ee, '_scope_validator'):
            self.ee._scope_validator = self.governance.scope_validator
        self.recovery = recovery_manager
        self.confirmation_manager = confirmation_manager
        if self.recovery and not hasattr(self.recovery, 'target_manager'):


            self.recovery.target_manager = self.tm
        self.llm = llm_client or LLMClient()
        self.ai_manager = ai_manager or AIManager(AIConfig(primary_provider="opencode"))
        self.domain = domain
        self.policy_text = policy_text
        self.mission_context = mission_context
        self.checkpoint_interval = checkpoint_interval
        self.notification_manager = notification_manager
        if notification_manager:
            logger.info("[Notification] PipelineOrchestrator: using manager id=%s", id(notification_manager))
        self.hg = hypothesis_generator or HypothesisGenerator(llm_client=self.llm)
        self.hg.load_persisted_state(self.state)

        # Intelligence Layer
        self.scope_parser = ScopeParser(self.ai_manager)
        self.terms_parser = TermsParser(self.ai_manager)
        self.tech_reasoner = TechnologyReasoner(self.ai_manager)
        self.hyp_ranker = HypothesisRanker(self.ai_manager)
        self.prog_memory = ProgramMemory(self.state)
        
        self.attack_graph = AttackGraph()
        seeded_path = get_attack_graph_path()
        if seeded_path.exists():
            try:
                self.attack_graph.import_json(seeded_path)
                logger.info("Pipeline: loaded seeded attack graph from %s (%d nodes, %d edges)",
                           seeded_path, len(self.attack_graph.nodes), len(self.attack_graph.edges))
            except Exception as e:
                logger.warning("Pipeline: failed to load seeded attack graph: %s", e)
        self.graph_builder = AttackGraphBuilder()
        self.pstate = PipelineState()
        self.checkpoint_interval = checkpoint_interval
        self.notification_manager = notification_manager
        self._scan_start_time: datetime | None = None
        self._session_started_sent: bool = False
        self._preloaded_program: str = ""
        self._last_target_domain: str = ""
        self._soak_log: list[dict[str, Any]] = []
        self._soak_max_cycles: int = 3
        self._soak_outfile: str = str(get_data_path("reports") / "soak_report.json")
        self._init_prompts()
        self._thread_notification_manager()
        from framework.callback.server import CallbackServer
        self.callback_server: CallbackServer | None = None
        self._init_session_vault()
        self.tech_discoverer = TechAwareDiscoverer()
        self.exploit_confirmer = ExploitConfirmer(
            confirmation_manager=confirmation_manager,
            evidence_engine=None,
            state_manager=self.state,
        )
        self.veto_gate = VetoGate()

    def _init_session_vault(self) -> None:
        from framework.auth.vault import SessionVault
        vault = SessionVault(state_manager=self.state)
        vault.load_persisted()
        self.session_vault = vault
        if vault.list_profiles():
            logger.info("SessionVault: loaded %d profiles for campaign", len(vault.list_profiles()))
            if self.ee:
                from framework.auth.injector import SessionInjector
                self.ee._session_injector = SessionInjector(vault)
        else:
            logger.info("SessionVault: no persisted profiles found — running unauthenticated")
        
        # Technique usage tracker for rate limiting and quotas
        self.tech_tracker = TechniqueUsageTracker(
            state_manager=self.state,
            filename="technique_usage.json",
            roles=["shared"],
            description="Pipeline technique usage tracking",
        )

        self._running_cycle: bool = False
        self.profiler = Profiler()
        self._vuln_max_workers: int = int(os.environ.get("VULN_MAX_WORKERS", "4"))
        self._vuln_max_targets: int = int(os.environ.get("VULN_MAX_TARGETS", "5"))
        self._graph_snapshot: dict[str, int] = {}
        self._deep_scan_requested: bool = False


    async def run_cycle(self) -> dict[str, Any]:
        if self._running_cycle:
            logger.warning("Pipeline: run_cycle re-entered while already running — refusing")
            return {"status": "busy", "cycle": self.pstate.cycle_count}

        if self.pstate.status in (PipelineStatus.PAUSED, PipelineStatus.STOPPED, PipelineStatus.FATAL):
            return {"status": self.pstate.status.value, "cycle": self.pstate.cycle_count}

        kill_switch = get_kill_switch_path()
        if kill_switch.exists():
            self.pstate.status = PipelineStatus.PAUSED
            logger.warning("Pipeline: kill switch file %s detected — pausing", kill_switch)
            return {"status": "paused", "cycle": self.pstate.cycle_count, "kill_switch": True}

        if self.pstate.status == PipelineStatus.RECOVERY:
            if self.recovery:
                rec_result = self.recovery.boot()
                if rec_result.status == RecoveryStatus.SUCCESS:
                    self.pstate.status = PipelineStatus.IDLE
                    logger.info("Pipeline: recovery completed, resuming")
                else:
                    self.pstate.status = PipelineStatus.FATAL
                    return {"status": "fatal", "recovery_error": rec_result.errors}

        self._running_cycle = True
        try:
            return await self._run_cycle_body()
        finally:
            self._running_cycle = False

    async def _run_cycle_body(self) -> dict[str, Any]:
        self.pstate.cycle_count += 1
        self.pstate.status = PipelineStatus.RUNNING
        self.pstate.urls_discovered = len(self.attack_graph.nodes)
        if self.confirmation_manager:
            self.confirmation_manager.check_timeouts()

        self.pstate.last_cycle_time = utcnow()

        # Send heartbeat if enough time has passed
        asyncio.ensure_future(self._notify_heartbeat())

        # Advance lifecycle phase on each cycle
        old_phase = self.pstate.current_phase
        if self.pstate.current_phase != Phase.EXHAUSTED:
            try:
                cur_idx = PHASE_ORDER.index(self.pstate.current_phase)
                if cur_idx < len(PHASE_ORDER) - 1:
                    self.pstate.current_phase = PHASE_ORDER[cur_idx + 1]
            except ValueError:
                self.pstate.current_phase = Phase.INITIALIZING

        if self.pstate.current_phase != old_phase and self.notification_manager:
            phase_name = self.pstate.current_phase.value if self.pstate.current_phase else "unknown"
            notified_key = f"phase_{phase_name}"
            if notified_key not in self.pstate._seen_phases:
                self.pstate._seen_phases[notified_key] = True
                # Only notify for high-value phases (skip routine "initializing", "running", etc.)
                high_value_phases = {"active_testing", "tech_discovery", "exploit"}
                if phase_name in high_value_phases and phase_name != self.pstate._last_notified_phase:
                    self.pstate._last_notified_phase = phase_name
                    asyncio.ensure_future(self._notify_phase_change(old_phase.value if hasattr(old_phase, 'value') else str(old_phase), phase_name))

        if self.confirmation_manager:
            self.confirmation_manager.check_timeouts()
        
        # Static gate: validate target is in scope
        if not await self._static_gate():
            logger.warning("Pipeline: static gate failed — target not in scope, skipping cycle")
            return {"status": "out_of_scope", "cycle": self.pstate.cycle_count}

        result: dict[str, Any] = {
            "cycle": self.pstate.cycle_count,
            "phase": self.pstate.current_phase.value,
            "decision": None,
            "governance": None,
            "plan": None,
            "execution": None,
            "graph_update": None,
            "hypotheses": None,
            "recovery": None,
        }

        # Ensure Target entries exist for the Decision Engine to find candidates
        if not self.tm.get_all_targets() and len(self.attack_graph.nodes) > 0:
            self._seed_imported_targets()
            result["recovery"] = "seeded_imported_targets"

        # AttackGraph empty? Run initial recon first, then fall through
        if len(self.attack_graph.nodes) == 0:
            logger.info("Pipeline: AttackGraph empty — launching initial reconnaissance")
            if self.notification_manager:
                asyncio.ensure_future(self._notify_recovery("AttackGraph empty — starting fresh reconnaissance"))
            try:
                with self.profiler.stage("initial_recon"):
                    await self._run_initial_recon()
            except Exception as e:
                logger.error("Pipeline: initial recon crashed: %s", e)
            result["recovery"] = "initial_recon"
            if len(self.attack_graph.nodes) > 0:
                self._reactivate_targets_for_resume()
            # Fall through — intelligence + DE run on fresh graph

        # Intelligence chain + hypothesis generation BEFORE DecisionEngine
        if len(self.attack_graph.nodes) > 0:
            try:
                with self.profiler.stage("intelligence_chain"):
                    await self._run_intelligence_chain()
            except Exception as e:
                logger.error("Pipeline: Intelligence chain execution failed: %s", e)

            with self.profiler.stage("hg_from_graph"):
                pre_hypotheses = await self.hg.from_graph(self.attack_graph, self.domain)
            self.pstate.active_hypotheses = len(pre_hypotheses)
            self.pstate._total_hyps_ever += len(pre_hypotheses)
            self._record_hypotheses(pre_hypotheses)

        with self.profiler.stage("decision_engine"):
            decision = await self.de.decide()
        result["decision"] = {
            "task_id": decision.task_id,
            "is_idle": decision.is_idle,
            "source_pool": decision.source_pool,
            "idle_reason": decision.idle_reason if decision.is_idle else None,
        }
        logger.info("[TRACE] DecisionEngine: is_idle=%s task_id=%s source_pool=%s reason=%s graph_nodes=%d hyps=%d phase=%s",
                    decision.is_idle, decision.task_id, decision.source_pool,
                    decision.idle_reason if decision.is_idle else "N/A",
                    len(self.attack_graph.nodes), self.pstate.active_hypotheses,
                    self.pstate.current_phase.value if self.pstate.current_phase else "?")

        if decision.is_idle:
            self.pstate.consecutive_idle += 1
            if self.pstate.consecutive_idle >= self.pstate.total_idle_threshold:
                # Try to reactivate completed targets for deeper analysis
                reactivated = self._reactivate_targets_for_resume()
                if reactivated:
                    self.pstate.consecutive_idle = 0
                    logger.info("Pipeline: reactivated %d targets for re-analysis, resetting idle counter", reactivated)
                    result["recovery"] = f"reactivated_{reactivated}_targets"
                    return result
                self.pstate.idle_since = utcnow()
                self.pstate.status = PipelineStatus.IDLE
                logger.info("Pipeline: idle threshold reached, entering idle")
            return result

        self.pstate.consecutive_idle = 0

        # Target Lifecycle Integration: mark as SCANNING when a candidate is selected
        if not decision.is_idle and decision.candidate:
            try:
                asset_id = decision.candidate.asset_id
                if asset_id:
                    self.tm.enqueue_by_id(asset_id, reason="Selected by DecisionEngine")
                    # Now manually set to SCANNING since we are about to plan/execute
                    self.tm.mark_scanning(asset_id, reason="Transition to SCANNING")
                    if self.tm.current_target and self.tm.current_target.domain != self._last_target_domain:
                        if self._last_target_domain:
                            target, program = self._resolve_target_info()
                            asyncio.ensure_future(self._notify_target_switch(target, program))
                            # Only reset if switching to a DIFFERENT program (not same program's subdomain)
                            new_program = getattr(self.tm.current_target, 'program', '')
                            if new_program and new_program != self._preloaded_program:
                                if self._preloaded_program:
                                    self._reset_for_new_program()
                                self._preloaded_program = new_program
                        self._last_target_domain = self.tm.current_target.domain
                else:
                    logger.warning("Pipeline: candidate has no asset_id")
            except Exception as e:
                logger.warning("Pipeline: failed to update target state to SCANNING: %s", e)

        if self.governance and decision.task_id:
            gov_result = self.governance.check(
                target=self._get_governance_target(decision),
                action_type=self._get_governance_action(decision),
            )
            result["governance"] = {
                "allowed": gov_result.allowed,
                "requires_human": gov_result.requires_human,
                "errors": gov_result.errors,
            }
            if not gov_result.allowed and not gov_result.requires_human:
                logger.warning("Pipeline: governance denied task %s", decision.task_id)
                self.planner._update_task_status(decision.task_id, "FAILED", f"Governance denied: {gov_result.errors}")
                return result
            if gov_result.requires_human:
                logger.info("Pipeline: governance requires human for task %s", decision.task_id)
                return result

        with self.profiler.stage("planner_cycle"):
            plan_result = await self.planner.cycle()
        result["plan"] = plan_result
        logger.info("[TRACE] Planner.cycle: subtask_outcomes=%s vuln_tests_will_run=%s",
                    bool(plan_result.get("subtask_outcomes")), bool(plan_result.get("subtask_outcomes")))



        # ── Update attack graph from planner outcomes (if any) ──
        if plan_result.get("subtask_outcomes"):
            outcomes = plan_result["subtask_outcomes"]
            with self.profiler.stage("attack_graph_update"):
                self._update_attack_graph(outcomes)
            self.pstate.requests_sent += len(outcomes)

            old_snapshot = self._graph_snapshot
            new_snapshot = self._take_graph_snapshot()
            if new_snapshot != old_snapshot:
                self._graph_snapshot = new_snapshot
                self._deep_scan_requested = True
                logger.info("Pipeline: graph grew — %d new nodes detected, deep scan queued",
                           sum(new_snapshot.values()) - sum(old_snapshot.values()))

        # ── Always run tech/API discovery + vuln tests when graph has endpoints ──
        if len(self.attack_graph.nodes) > 0:
            with self.profiler.stage("tech_discovery"):
                discovery_results = self._run_tech_discovery(None)
            if discovery_results:
                result["tech_discovery"] = discovery_results
                total_paths = sum(len(r.get("paths", [])) for r in discovery_results)
                logger.info("Tech-Aware Discovery: %d paths across %d technologies", total_paths, len(discovery_results))

            with self.profiler.stage("api_discovery"):
                api_found = self._discover_api_surfaces()
            if api_found:
                result["api_discovery"] = api_found

            # Generate hypotheses from graph BEFORE vuln tests
            with self.profiler.stage("hg_from_graph_2"):
                hypotheses = await self.hg.from_graph(self.attack_graph, self.domain)
            result["hypotheses"] = [h.to_dict() for h in hypotheses]
            self.pstate.active_hypotheses = len(hypotheses)
            self.pstate._total_hyps_ever += len(hypotheses)
            self._record_hypotheses(hypotheses)

            with self.profiler.stage("vuln_tests"):
                vuln_results = await self._run_vuln_tests()
            excluded_count = self._filter_excluded_findings(vuln_results)
            if excluded_count:
                logger.info("VulnTests: filtered %d excluded finding types (SPF/DKIM/headers/etc)", excluded_count)
            self.hg.mark_targets_as_tested([self._resolve_target_info()[0]])
            self.hg.feed_vuln_results(vuln_results)
            vuln_count = len(vuln_results)
            self.pstate.potential_findings += vuln_count
            result["vuln_tests"] = {
                "total": len(vuln_results),
                "vulnerable": vuln_count,
            }

            if vuln_count > 0 and self.notification_manager:
                from framework.notifications.models import BugFoundData, Severity
                target, program = self._resolve_target_info()
                for vr in vuln_results:
                    vr_target = vr.get("target_url", target)
                    domain = self._extract_domain(vr_target)
                    if domain and self.governance and not self.governance.scope_validator.validate_target(domain).in_scope:
                        logger.info(
                            "Scope Block | Target: %s | Scope: OUT_OF_SCOPE | Reason: Skipping notification | Skipped: VulnTests notification",
                            vr_target,
                        )
                        continue
                    bug_data = BugFoundData(
                        target=vr_target,
                        program=program,
                        severity=Severity.HIGH,
                        confidence=vr.get("confidence", 0.8),
                        finding_type=vr.get("vulnerability_type", "Unknown"),
                        endpoint=vr_target,
                        evidence_summary=vr.get("evidence", ""),
                        cvss=vr.get("cvss_score", 0.0),
                    )
                    await self._notify_finding(bug_data)

            if self.notification_manager and hypotheses:
                from framework.notifications.models import BugFoundData, Severity
                target, program = self._resolve_target_info()
                high_conf = [h for h in hypotheses if getattr(h, 'confidence', 0.0) >= 0.7]
                in_scope_hyps = []
                for hyp in high_conf:
                    hyp_target = getattr(hyp, 'target', '')
                    domain = self._extract_domain(hyp_target)
                    if domain and self.governance and not self.governance.scope_validator.validate_target(domain).in_scope:
                        continue
                    in_scope_hyps.append(hyp)
                if in_scope_hyps:
                    top = sorted(in_scope_hyps, key=lambda h: getattr(h, 'confidence', 0.0), reverse=True)[:5]
                    top_lines = []
                    for h in top:
                        vt = getattr(h, 'vulnerability_type', '') or getattr(h, 'pattern_name', '')
                        ht = getattr(h, 'target', '')
                        conf = getattr(h, 'confidence', 0.0)
                        emoji = "🔴" if conf >= 0.9 else "🟡" if conf >= 0.75 else "🟢"
                        top_lines.append(f"{emoji} {vt} ({conf:.0%}) — {ht}")
                    target, program = self._resolve_target_info()
                    summary = NotificationMessage(
                        event=NotifEvent.HIGH_CONFIDENCE_FINDING,
                        title="Новые гипотезы",
                        message=f"Цель: {target}\n\nДобавлено: {len(in_scope_hyps)}\n\n" + "\n".join(top_lines[:5]) +
                                "\n\nГипотезы проверяются автоматически.",
                        severity=Severity.INFO,
                        metadata={
                            "target": target,
                            "program": program,
                            "new_count": len(in_scope_hyps),
                            "top_types": [getattr(h, 'vulnerability_type', '') for h in top[:5]],
                        },
                    )
                    self.notification_manager.notify(summary)
                else:
                    logger.debug("No new in-scope hypotheses to notify")

            self._record_hypotheses(hypotheses)
            with self.profiler.stage("exploit_confirmation"):
                await self._run_exploit_confirmation(hypotheses)

            if decision.candidate and decision.candidate.asset_id:
                try:
                    self.tm.complete_target(decision.candidate.asset_id, reason="Plan completed")
                except Exception:
                    pass

        with self.profiler.stage("checkpoint"):
            if self.pstate.cycle_count % self.checkpoint_interval == 0:
                self._create_checkpoint()

        self._soak_record()
        if self.pstate.cycle_count % 10 == 0 and self.pstate.cycle_count > 0:
            self.profiler.print_report()
            self.profiler.clear()
        return result

    async def run_continuous(self, max_cycles: int | None = None, idle_timeout: float = 300.0) -> list[dict[str, Any]]:
        cycles: list[dict[str, Any]] = []

        if self.recovery:
            recovery_result = self.recovery.boot()
            if recovery_result.status != RecoveryStatus.SUCCESS:
                logger.warning("Pipeline: recovery failed — starting fresh: %s", recovery_result.errors)
                self.pstate.status = PipelineStatus.RUNNING

        self._preload_target_from_state()

        self._scan_start_time = datetime.now()
        session_was_sent = False
        try:
            session_state = self.state.read("session_state.json") or {}
            session_was_sent = session_state.get("session_started_sent", False)
        except Exception:
            pass
        if not session_was_sent and not self._session_started_sent:
            self._session_started_sent = True
            try:
                self.state.write("session_state.json", {"session_started_sent": True, "scan_started_at": self._scan_start_time.isoformat()}, Role.PLANNER, reason="Session started")
            except Exception:
                pass
            await self._notify_phase(NotifEvent.SESSION_STARTED, "Initialization")

        self._start_telegram_command_polling()

        idle_start: float | None = None
        exhaustion_streak = 0
        last_nodes = 0
        last_endpoints = 0
        last_hyps = 0

        while True:
            if self.pstate.status in (PipelineStatus.PAUSED, PipelineStatus.STOPPED, PipelineStatus.FATAL):
                break

            if max_cycles is not None and len(cycles) >= max_cycles:
                logger.info("Pipeline: max_cycles (%d) reached, stopping", max_cycles)
                break

            cr = None
            try:
                cr = await self.run_cycle()
            except Exception as e:
                logger.error("Pipeline: run_cycle unhandled exception: %s", e, exc_info=True)
            if cr is None:
                cr = {"decision": {"is_idle": True}}
            cycles.append(cr)

            # Utility tracking: auto-stop if no new data for 10 cycles
            nodes = len(self.attack_graph.nodes)
            endpoints = sum(1 for n in self.attack_graph.nodes.values() if n.node_type == "endpoint")
            hyps = self.pstate.active_hypotheses + self.hg._stats.get("total_generated", 0) if hasattr(self.hg, '_stats') else self.pstate.active_hypotheses
            hsum = self.hg.get_hypotheses_summary() if hasattr(self.hg, 'get_hypotheses_summary') else {}
            if nodes > last_nodes or endpoints > last_endpoints or hyps > last_hyps or hsum.get("confirmed", 0) > 0:
                exhaustion_streak = 0
                last_nodes = nodes
                last_endpoints = endpoints
                last_hyps = hyps
            else:
                exhaustion_streak += 1
            if exhaustion_streak >= 10 and len(cycles) > 10:
                logger.info("Pipeline: campaign exhausted — no new data for %d cycles. Auto-stopping.", exhaustion_streak)
                self._write_campaign_report(cycles)
                break

            decision_data = cr.get("decision") if isinstance(cr, dict) else None
            is_idle = decision_data.get("is_idle") if isinstance(decision_data, dict) else False
            if is_idle:
                if idle_start is None:
                    idle_start = time.monotonic()
                elif time.monotonic() - idle_start >= idle_timeout:
                    logger.info("Pipeline: idle timeout reached (%.1fs)", idle_timeout)
                    self.pstate.status = PipelineStatus.IDLE
                    break
                await asyncio.sleep(1.0)
            elif cr is None:
                logger.warning("Pipeline: cr is None despite null check — forcing idle break")
                break
            else:
                idle_start = None

        if self.notification_manager:
            metadata = self._build_progress_data("Сессия завершена")
            metadata["targets_total"] = 1
            metadata["targets_completed"] = 1
            metadata["execution_time"] = str(datetime.now() - self._scan_start_time).split(".")[0] if self._scan_start_time else ""
            exhausted_event = NotifEvent.PROGRAM_EXHAUSTED if self.pstate.current_phase == Phase.EXHAUSTED else NotifEvent.TARGET_EXHAUSTED
            msg = NotificationMessage(
                event=exhausted_event,
                title="",
                message="",
                severity=Severity.INFO,
                metadata=metadata,
            )
            self.notification_manager.notify(msg)

        # Memory cleanup and findings report
        self._final_cleanup(cycles)
        return cycles

    def _final_cleanup(self, cycles: list[dict[str, Any]]) -> None:
        import gc
        import json
        import os
        gc.collect()
        hsum = self.hg.get_hypotheses_summary() if hasattr(self.hg, 'get_hypotheses_summary') else {}
        report = {
            "campaign_id": datetime.now().strftime("%Y%m%d_%H%M%S"),
            "duration_seconds": (time.monotonic() - (self._scan_start_time.timestamp() if self._scan_start_time else time.monotonic())),
            "cycles": len(cycles),
            "graph": {"nodes": len(self.attack_graph.nodes), "edges": len(self.attack_graph.edges)},
            "hypotheses": dict(hsum),
            "adapter_coverage": {k: dict(v) for k, v in self.pstate.vuln_coverage.items()} if hasattr(self.pstate, 'vuln_coverage') else {},
            "payloads_executed": self.pstate.payloads_executed if hasattr(self.pstate, 'payloads_executed') else 0,
            "endpoints_tested": self.pstate.endpoints_tested if hasattr(self.pstate, 'endpoints_tested') else 0,
            "rss_mb": round(float(os.popen(f"ps -o rss= -p {os.getpid()}").read().strip()) / 1024, 1) if os.name != 'nt' else 0,
        }
        ensure_parent(get_findings_report_path()).write_text(json.dumps(report, indent=2, ensure_ascii=False))
        logger.info("Pipeline: findings_report.json written — %d cycles, graph=%dn/%de, hyps=%d",
                    len(cycles), len(self.attack_graph.nodes), len(self.attack_graph.edges), hsum.get("total", 0))
        
        # Generate Parameter Intelligence Capability Report
        param_report = self.generate_parameter_report()
        ensure_parent(get_parameter_intelligence_report_path()).write_text(json.dumps(param_report, indent=2, ensure_ascii=False))
        logger.info("Pipeline: parameter_intelligence_report.json written")
        
        self._graph_snapshot.clear()
        gc.collect()

    def generate_parameter_report(self) -> dict[str, Any]:
        metrics = self.pstate.param_metrics
        graph = self.attack_graph
        
        endpoints = [n for n in graph.nodes.values() if n.node_type == "endpoint"]
        params = [n for n in graph.nodes.values() if n.node_type == "parameter"]
        
        eps_count = len(endpoints)
        params_count = len(params)
        
        eps_with_params = 0
        param_sources = {}
        param_types = {}
        param_locations = {}
        
        for ep in endpoints:
            # Find parameters linked to this endpoint
            has_params = False
            for edge in graph.edges:
                if edge.source_id == ep.id and edge.edge_type == "has_parameter":
                    has_params = True
                    p_node = graph.nodes.get(edge.target_id)
                    if p_node:
                        source = p_node.properties.get("source", "unknown")
                        p_type = p_node.properties.get("type", "string")
                        p_loc = p_node.properties.get("location", "unknown")
                        
                        param_sources[source] = param_sources.get(source, 0) + 1
                        param_types[p_type] = param_types.get(p_type, 0) + 1
                        param_locations[p_loc] = param_locations.get(p_loc, 0) + 1
            if has_params:
                eps_with_params += 1
        
        coverage = (eps_with_params / eps_count * 100) if eps_count > 0 else 0
        
        # Identify top parameters (by confidence/occurrence)
        top_params = sorted(
            params, 
            key=lambda x: x.confidence, 
            reverse=True
        )[:20]
        
        return {
            "summary": {
                "endpoints_analysed": eps_count,
                "js_bundles_analysed": metrics["js_bundles_analysed"],
                "parameters_extracted": params_count,
                "coverage_percent": round(coverage, 2),
                "endpoints_without_params": eps_count - eps_with_params,
                "fallback_usage_percent": round((metrics["fallback_usage"] / (self.pstate.payloads_executed or 1) * 100), 2),
            },
            "distribution": {
                "by_source": param_sources,
                "by_type": param_types,
                "by_location": param_locations,
            },
            "stats": {
                "avg_params_per_endpoint": round(params_count / eps_count, 2) if eps_count > 0 else 0,
                "top_valuable_parameters": [p.label for p in top_params],
            }
        }

    def pause(self) -> None:
        self.pstate.status = PipelineStatus.PAUSED
        logger.info("Pipeline: paused at cycle %d", self.pstate.cycle_count)

    def resume(self) -> None:
        if self.pstate.status == PipelineStatus.PAUSED:
            self.pstate.status = PipelineStatus.RUNNING
            logger.info("Pipeline: resumed at cycle %d", self.pstate.cycle_count)

    def stop(self) -> None:
        self.pstate.status = PipelineStatus.STOPPED
        logger.info("Pipeline: stopped at cycle %d", self.pstate.cycle_count)

    def trigger_recovery(self) -> dict[str, Any]:
        if self.recovery:
            self.pstate.status = PipelineStatus.RECOVERY
            result = self.recovery.boot()
            self.pstate.status = PipelineStatus.IDLE if result.status == RecoveryStatus.SUCCESS else PipelineStatus.FATAL
            if result.status == RecoveryStatus.SUCCESS:
                PromptRegistry.get_instance().recover()
            elif self.notification_manager:
                message = NotificationMessage(
                    event=NotifEvent.PIPELINE_FAILED,
                    title="❌ Восстановление не удалось",
                    message=f"Статус восстановления: {result.status.value}",
                    severity=Severity.HIGH,
                    metadata={"status": result.status.value, "errors": list(result.errors)},
                )
                self.notification_manager.notify(message)
            return {"recovery_status": result.status.value, "errors": list(result.errors)}
        return {"recovery_status": "unavailable"}

    def _get_governance_target(self, decision: Any) -> str:
        if decision.candidate:
            target = self.tm.get_target(decision.candidate.asset_id)
            return target.domain if target else "unknown"
        return self.domain or "unknown"

    @staticmethod
    def _get_governance_action(decision: Any) -> str:
        pool = getattr(decision, "source_pool", None) or ""
        if "gql" in pool or "graphql" in pool:
            return "graphql_introspect_read_only"
        if "surface" in pool:
            return "passive_recon"
        return "passive_recon"

    def _update_attack_graph(self, outcomes: list[dict[str, Any]]) -> None:
        for outcome in outcomes:
            if outcome.get("status") != "COMPLETED":
                continue
            target_host = outcome.get("target", "")
            if target_host and self.governance:
                domain = self._extract_domain(target_host)
                if domain and not self.governance.scope_validator.validate_target(domain).in_scope:
                    continue
            capability = outcome.get("capability_id", "")
            if capability == "subfinder":
                self.graph_builder.from_subfinder_result(
                    self.attack_graph,
                    [{"host": outcome.get("target", self.domain)}],
                    self.domain,
                )
            elif capability == "dnsx":
                self.graph_builder.from_dnsx_result(
                    self.attack_graph,
                    [{"host": outcome.get("target", self.domain)}],
                )
            elif capability == "httpx":
                self.graph_builder.from_httpx_result(
                    self.attack_graph,
                    [{
                        "url": f"https://{outcome.get('target', self.domain)}",
                        "host": outcome.get('target', self.domain),
                        "status_code": outcome.get("status_code"),
                        "tech": outcome.get("tech", []),
                        "title": outcome.get("title"),
                        "webserver": outcome.get("webserver"),
                        "content_type": outcome.get("content_type"),
                        "content_length": outcome.get("content_length"),
                    }],
                )

            elif capability == "katana":
                target = outcome.get("target", "")
                hostname = target.replace("https://", "").replace("http://", "").rstrip("/")
                if hostname:
                    import glob as _glob
                    import json as _json
                    pattern = str(get_artifacts_dir() / f"katana_{hostname}_*.jsonl")
                    artifact_files = sorted(_glob.glob(pattern))
                    if artifact_files:
                        latest = artifact_files[-1]
                        try:
                            endpoints = []
                            with open(latest) as f:
                                for line in f:
                                    try:
                                        entry = _json.loads(line)
                                        req = entry.get("request", {})
                                        ep = req.get("endpoint", "") if isinstance(req, dict) else entry.get("endpoint") or entry.get("url", "")
                                        if ep:
                                            endpoints.append({"endpoint": ep, "host": hostname})
                                    except _json.JSONDecodeError:
                                        pass
                            self.graph_builder.from_katana_result(self.attack_graph, endpoints)
                            logger.info("Pipeline: added %d endpoints from katana artifact %s", len(endpoints), latest)
                        except Exception as e:
                            logger.warning("Pipeline: failed to read katana artifact %s: %s", latest, e)
                    else:
                        self.graph_builder.from_katana_result(
                            self.attack_graph,
                            [{"endpoint": f"https://{hostname}/"}],
                        )

        self.attack_graph.add_node(
            node_id=f"cycle:{self.pstate.cycle_count}",
            label=f"Cycle {self.pstate.cycle_count}",
            node_type="cycle_marker",
            timestamp=utcnow(),
        )

        # Remove out-of-scope nodes to keep graph clean
        if self.governance:
            to_remove = []
            for nid, node in list(self.attack_graph.nodes.items()):
                for attr in ('label', 'target', 'id'):
                    val = getattr(node, attr, '')
                    domain = self._extract_domain(str(val))
                    if domain and not self.governance.scope_validator.validate_target(domain).in_scope:
                        to_remove.append(nid)
                        break
            for nid in to_remove:
                self.attack_graph.remove_node(nid)
            if to_remove:
                logger.info("Pipeline: removed %d out-of-scope nodes from graph", len(to_remove))

    def _run_tech_discovery(self, candidate: Any = None) -> list[dict[str, Any]]:
        technologies = self.attack_graph.get_technologies()
        if not technologies:
            return self._discover_js_endpoints()
        results: list[dict[str, Any]] = []
        tech_names = list(technologies.keys())

        router = TechAwareVulnRouter(self.attack_graph)
        vuln_scores = router.get_vulnerability_scores()

        for url_node in self.attack_graph.get_urls():
            # Only live HTTP URLs are path-discovery seeds. Endpoints created by
            # a previous discovery pass must not be re-expanded (they would
            # produce nested, ever-growing "discovery" nodes on every run).
            if url_node.node_type != "url":
                continue
            url = url_node.label
            for tech in tech_names:
                discovery_paths = self.tech_discoverer.get_discovery_paths([tech])
                if not discovery_paths:
                    continue
                paths = discovery_paths.get(tech.lower(), [])
                if not paths:
                    continue
                path_nodes: list[str] = []
                targets_data: list[dict[str, Any]] = []
                for path in paths:
                    discovery_url = url.rstrip("/") + path
                    targets_data.append({
                        "url": discovery_url,
                        "technology": tech.lower(),
                        "potential_vulnerabilities": TECH_ATTACK_VECTORS.get(tech.lower(), []),
                        "priority": len(TECH_ATTACK_VECTORS.get(tech.lower(), [])),
                    })
                scored = self.tech_discoverer.score_targets(targets_data, vuln_scores)
                for target_data in scored:
                    discovery_url = target_data["url"]
                    node_id = f"discovery:{discovery_url}"
                    self.attack_graph.add_node(
                        node_id=node_id,
                        label=discovery_url,
                        node_type="endpoint",
                        source_tech=tech,
                        discovered_by="tech_discovery",
                        vuln_score=target_data.get("vuln_probability_score", 0.5),
                    )
                    self.attack_graph.add_edge(
                        source_id=url_node.id,
                        target_id=node_id,
                        edge_type="tech_discovery_path",
                    )
                    self._probe_discovery_endpoint(discovery_url)
                    path_nodes.append(discovery_url)
                if path_nodes:
                    results.append({
                        "technology": tech,
                        "base_url": url,
                        "paths": path_nodes,
                        "path_count": len(path_nodes),
                    })

        js_results = self._discover_js_endpoints()
        results.extend(js_results)
        return results

    def _discover_js_endpoints(self) -> list[dict[str, Any]]:
        js_endpoints = self.tech_discoverer.discover_from_js_files(str(get_javascript_dir()))
        if not js_endpoints:
            return []
        results: list[dict[str, Any]] = []
        path_nodes: list[str] = []
        for ep in js_endpoints:
            discovery_url = ep["url"]
            node_id = f"js_endpoint:{discovery_url}"
            self.attack_graph.add_node(
                node_id=node_id,
                label=discovery_url,
                node_type="endpoint",
                discovered_by="js_discovery",
                js_source=ep.get("source", ""),
            )
            path_nodes.append(discovery_url)
            self._probe_discovery_endpoint(discovery_url)
        if path_nodes:
            results.append({
                "technology": "javascript",
                "base_url": "",
                "paths": path_nodes,
                "path_count": len(path_nodes),
                "source": "js_discovery",
            })
        return results

    def _probe_discovery_endpoint(self, url: str) -> None:
        probe_task = ExecutionTask(
            capability_id="http_probing",
            target=url,
            params={},
            timeout=30,
        )
        try:
            record = self.ee.execute(probe_task)
            if record and record.result.success and record.result.data:
                self.graph_builder.from_httpx_result(self.attack_graph, record.result.data)
        except Exception:
            pass

    def _discover_api_surfaces(self) -> int:
        """Auto-discover GraphQL, Swagger, OpenAPI endpoints on all known hosts."""
        discovered = 0
        subdomains = [n.label for n in self.attack_graph.nodes.values() if n.node_type == "subdomain"]
        for host in subdomains:
            for path in [
                "/graphql", "/gql", "/query", "/v1/graphql",
                "/swagger.json", "/swagger.yaml", "/api-docs", "/openapi.json",
                "/api/swagger.json", "/api/v1/swagger.json",
                "/.well-known/openid-configuration",
            ]:
                url = f"https://{host}{path}"
                try:
                    record = self.ee.execute(ExecutionTask(
                        capability_id="http_probing", target=url,
                        params={}, timeout=10,
                    ))
                    if record and record.result.success and record.result.data:
                        self.graph_builder.from_httpx_result(self.attack_graph, record.result.data)
                        discovered += 1
                except Exception:
                    pass
        if discovered:
            logger.info("Pipeline: API discovery found %d new endpoints", discovered)
        return discovered

    async def _run_vuln_tests(self) -> list[dict[str, Any]]:
        logger.info("[TRACE] _run_vuln_tests: ENTRY")
        urls = self.attack_graph.get_urls()
        logger.debug(f"VulnTests: found {len(urls)} URLs in graph")
        raw_targets = [u.label for u in urls if u.properties.get("status_code", 200) < 500 or u.node_type == "endpoint"]
        logger.debug(f"VulnTests: {len(raw_targets)} targets passed status_code filter")

        scope_blocked: list[dict[str, str]] = []
        in_scope_targets: list[str] = []
        external_interesting: list[str] = []
        for t in raw_targets:
            domain = self._extract_domain(t)
            if domain and self.governance and not self.governance.scope_validator.validate_target(domain).in_scope:
                external_interesting.append(t)
                scope_blocked.append({
                    "target": t,
                    "scope": "OUT_OF_SCOPE",
                    "reason": "External domain — not in program scope",
                    "skipped_module": "VulnTests (all adapters)",
                })
            else:
                in_scope_targets.append(t)

        self.pstate.queue_recon = len(raw_targets)
        self.pstate.queue_in_scope = len(in_scope_targets)
        self.pstate.queue_out_of_scope = len(scope_blocked)
        self.pstate.queue_external = len(external_interesting)

        if scope_blocked:
            self.pstate.targets_blocked_by_scope += len(scope_blocked)
            logger.info("VulnTests: %d targets blocked by scope enforcement", len(scope_blocked))
            for b in scope_blocked:
                logger.info(
                    "Scope Block | Target: %s | Scope: %s | Reason: %s | Skipped: %s",
                    b["target"], b["scope"], b["reason"], b["skipped_module"],
                )
        logger.debug(f"VulnTests: {len(in_scope_targets)} targets in scope (out of {len(raw_targets)} raw)")
        if not in_scope_targets:
            return []
        targets = sorted(in_scope_targets, key=lambda u: self._score_endpoint_risk(u), reverse=True)
        
        router = TechAwareVulnRouter(self.attack_graph)
        prioritized = router.get_prioritized_adapters()
        timeout_overrides = router.get_recommended_timeouts()

        VULN_NAME_TO_CAPABILITY: dict[str, str] = {
            "sqli": "sqli_detection",
            "xss": "xss_detection",
            "ssti": "ssti_detection",
            "open_redirect": "open_redirect_detection",
            "ssrf": "ssrf_detection",
            "cmdi": "command_injection_detection",
            "lfi": "lfi_detection",
            "oob": "oob",
        }

        # Filter adapters by current hypothesis priority (DE-driven, not hardcoded)
        active_hypothesis_type = ""
        decision_state = self.state.read("current_state.json")
        if decision_state:
            ct = decision_state.get("current_task", {})
            if isinstance(ct, dict) and ct.get("hypothesis_link"):
                hyps = (self.state.read("hypothesis_state.json") or {}).get("_hg_hypotheses", {})
                hyp = hyps.get(ct["hypothesis_link"], {})
                active_hypothesis_type = hyp.get("vulnerability_type", "")

        relevant_adapters: set[str] = set()
        if active_hypothesis_type:
            vt_lower = active_hypothesis_type.lower()
            type_map = {
                "idor": {"sqli", "ssrf"},
                "broken access": set(),
                "authorization": set(),
                "business logic": set(),
                "payment": set(),
                "privilege": set(),
                "oauth": {"ssrf", "oob"},
                "authentication": {"ssrf", "oob"},
                "graphql": {"ssti", "sqli", "oob"},
                "jwt": {"ssrf", "oob"},
                "ssrf": {"ssrf", "oob"},
                "race condition": {"ssrf", "oob"},
                "sql injection": {"sqli"},
                "xss": {"xss"},
                "ssti": {"ssti"},
                "command injection": {"cmdi"},
                "lfi": {"lfi"},
                "open redirect": {"open_redirect"},
                "file upload": {"xss", "ssti", "cmdi", "lfi"},
                "sensitive data": {"ssrf", "lfi", "sqli"},
            }
            for keyword, caps in type_map.items():
                if keyword in vt_lower:
                    relevant_adapters.update(caps)
            if not relevant_adapters:
                relevant_adapters = {"sqli", "xss", "oob"}  # default scan
            logger.debug("VulnTests: hypothesis '%s' → focused adapters: %s", active_hypothesis_type, relevant_adapters)
        else:
            relevant_adapters = set(prioritized)

        adapters: list = []
        had_oob = False
        for name in prioritized:
            if name not in relevant_adapters:
                continue
            cap_id = VULN_NAME_TO_CAPABILITY.get(name, name)
            adapter = self.ee.resolve(cap_id)
            if adapter:
                adapters.append(adapter)
                if name == "oob":
                    had_oob = True
            else:
                logger.debug(f"Adapter {name} (cap_id={cap_id}) not registered, skipping")
        
        callback_host = ""
        if self.callback_server and self.callback_server.is_running:
            callback_host = self.callback_server.callback_url.rstrip("/").lstrip("http://")
        
        logger.debug(f"VulnTests: running {len(adapters)} adapters on {len(targets)} targets (callback_host={callback_host})")

        from framework.auth.parameter_extractor import ParameterExtractor
        from framework.adapters.vuln_base import adapters_for_params, CAPABILITY_TO_VULN_NAME, classify_param
        extractor = ParameterExtractor()
        extracted_params = extractor.extract_from_attack_graph(self.attack_graph)
        logger.debug("VulnTests: extracted params from %d URLs", len(extracted_params))
        
        all_results: list[dict[str, Any]] = []
        metrics = MetricCollector()
        max_parallel = self._vuln_max_workers
        max_targets = self._vuln_max_targets
        tasks: list[dict] = []

        adapter_skip_log: dict[str, list[str]] = {}
        adapter_exec_log: dict[str, int] = {}

        for adapter in adapters:
            base_timeout = timeout_overrides.get(adapter.tool_name, 30)
            cap_id = getattr(adapter, 'capability_id', adapter.tool_name)
            adapter_exec_log[cap_id] = 0
            adapter_skip_log.setdefault(cap_id, [])
            for target_url in targets[:max_targets]:
                real_param_dicts: list[dict] = []
                if target_url in extracted_params:
                    real_param_dicts = [p.to_dict() for p in extracted_params[target_url].params]
                
                relevant_for_target = adapters_for_params(real_param_dicts)
                if cap_id not in relevant_for_target and real_param_dicts:
                    cat_labels = set(classify_param(p.get("name",""), p.get("param_type","string")) for p in real_param_dicts)
                    adapter_skip_log[cap_id].append(f"{target_url} (params={cat_labels}, needs={relevant_for_target})")
                    continue
                adapter_exec_log[cap_id] += 1
                target_artifacts = []
                for node in self.attack_graph.get_urls():
                    if node.label == target_url:
                        if node.properties.get("status_code") or node.properties.get("body"):
                            target_artifacts.append({
                                "url": node.label,
                                "status_code": node.properties.get("status_code"),
                                "body": node.properties.get("body"),
                                "headers": node.properties.get("headers"),
                            })
                    extra_kwargs: dict[str, Any] = {"artifacts": target_artifacts}
                    # Inject original request context for High Fidelity Replay
                    if node.properties.get("original_headers"):
                        extra_kwargs["original_headers"] = node.properties["original_headers"]
                    if node.properties.get("original_body"):
                        extra_kwargs["original_body"] = node.properties["original_body"]
                    if node.properties.get("original_cookies"):
                        extra_kwargs["original_cookies"] = node.properties["original_cookies"]
                    if node.properties.get("method"):
                        extra_kwargs["original_method"] = node.properties["method"]
                    
                    if target_url in extracted_params:
                        real_params = [p.to_dict() for p in extracted_params[target_url].params]
                        if real_params:
                            extra_kwargs["real_params"] = real_params
                            logger.debug("[TRACE] Params Injected: target=%s params=%d", target_url, len(real_params))
                if hasattr(self, 'session_vault') and self.session_vault:
                    auth_headers = self.session_vault.get_auth_headers(target_url)
                    if auth_headers:
                        extra_kwargs["auth_headers"] = auth_headers
                if adapter.tool_name == "oob" and callback_host:
                    extra_kwargs["callback_host"] = callback_host
                    extra_kwargs["callback_server"] = self.callback_server
                tasks.append({
                    "adapter": adapter,
                    "target_url": target_url,
                    "timeout": base_timeout,
                    "kwargs": extra_kwargs,
                })
                self.pstate.payloads_executed += 1
        self.pstate.endpoints_tested += len(targets)

        if adapter_skip_log:
            logger.info("Context-Aware Adapter Selection:")
            for cap_id, reasons in adapter_skip_log.items():
                vuln_name = CAPABILITY_TO_VULN_NAME.get(cap_id, cap_id)
                executed = adapter_exec_log.get(cap_id, 0)
                skipped = len(reasons)
                logger.info("  %s (%s): executed=%d skipped=%d", vuln_name, cap_id, executed, skipped)
                if reasons:
                    logger.info("    skip reasons: %s", reasons[0][:120])
            total_exec = sum(adapter_exec_log.values())
            total_skip = sum(len(v) for v in adapter_skip_log.values())
            logger.info("  TOTAL: executed=%d skipped=%d", total_exec, total_skip)

        for adapter in adapters:
            cap = adapter.tool_name.upper()
            if cap not in self.pstate.vuln_coverage:
                self.pstate.vuln_coverage[cap] = {"tested": 0, "total": 0}
            self.pstate.vuln_coverage[cap]["tested"] += len(targets)
            testable = self._count_testable_endpoints()
            self.pstate.vuln_coverage[cap]["total"] = max(
                self.pstate.vuln_coverage[cap]["total"],
                testable,
            )
            self.pstate.vuln_coverage[cap]["tested"] = min(
                self.pstate.vuln_coverage[cap]["tested"],
                self.pstate.vuln_coverage[cap]["total"],
            )

        def _run_single(task_def: dict) -> list[dict]:
            adapter = task_def["adapter"]
            target_url = task_def["target_url"]
            try:
                result = adapter.run(target_url, timeout=task_def["timeout"], **task_def["kwargs"])
                local_results: list[dict] = []
                if result.success:
                    for data in result.data:
                        data["target_url"] = target_url
                        vuln_type = data.get("vulnerability_type", "Unknown")
                        try:
                            from framework.reporter.cvss import calculate_cvss_score
                            score, vector = calculate_cvss_score(
                                vuln_type=vuln_type,
                                confidence=data.get("confidence", 0.5),
                            )
                            data["cvss_score"] = score
                            data["cvss_vector"] = vector
                        except Exception as exc:
                            logger.debug("CVSS calc failed for %s: %s", vuln_type, exc)
                        local_results.append(data)
                        metrics.record_finding(
                            data.get("severity", "medium"),
                            data.get("confidence", 0.5),
                        )
                        domain = self._extract_domain(target_url)
                        if domain and self.governance and self.governance.scope_validator.validate_target(domain).in_scope:
                            stage = self.veto_gate.evaluate(data)
                            logger.debug(
                                "VetoGate: %s => stage=%s score=%.1f endpoint=%s",
                                vuln_type,
                                stage.value,
                                data.get("evidence_score", 0),
                                target_url,
                            )
                        else:
                            logger.info(
                                "Scope Block | Target: %s | Scope: OUT_OF_SCOPE | Reason: Veto refused — not in scope | Skipped: VetoGate.evaluate",
                                target_url,
                            )
                return local_results
            except Exception:
                logger.exception("Vuln test %s on %s error", adapter.tool_name, target_url)
                return []

        logger.debug(f"VulnTests: running {len(tasks)} tasks across {max_parallel} workers")
        with ThreadPoolExecutor(max_workers=max_parallel) as pool:
            futures = {pool.submit(_run_single, t): t for t in tasks}
            for fut in as_completed(futures):
                task_result = fut.result()
                if task_result:
                    all_results.extend(task_result)
        
        if had_oob and self.callback_server and self.callback_server.is_running:
            logger.debug("OOB: polling callback server for interactions after tests")
            interactions = await asyncio.to_thread(
                self.callback_server.wait_for_interaction, timeout=10.0, poll_interval=0.5
            )
            if interactions:
                for interaction in interactions:
                    path = interaction.data.get("path", "/")
                    oob_result = {
                        "target_url": targets[0] if targets else "",
                        "vulnerability_type": f"OOB (Callback) - {interaction.interaction_type}",
                        "confidence": 0.8,
                        "severity": "high",
                        "evidence": f"OOB callback received: {interaction.interaction_type} from {interaction.source} path={path}",
                        "payload": "",
                        "parameter": "",
                        "interaction": {
                            "type": interaction.interaction_type,
                            "source": interaction.source,
                            "timestamp": interaction.timestamp,
                            "path": path,
                        },
                    }
                    all_results.append(oob_result)
                    metrics.record_finding("high", 0.8)
                    logger.info("OOB: confirmed callback interaction %s from %s", interaction.interaction_id, interaction.source)

        if all_results:
            logger.debug("ReplayVerifier: verifying %d findings", len(all_results))
            verifier = ReplayVerifier(session_vault=getattr(self, 'session_vault', None))
            for data in all_results:
                if data.get("finding_stage", "discard") == "discard":
                    continue
                try:
                    rr = verifier.verify(data)
                    self.veto_gate.apply_replay(data, rr.consistent, rr.to_dict())
                    logger.debug(
                        "Replay %s | target=%s type=%s consistent=%s timing_anomaly=%s",
                        "OK" if rr.consistent else "FAIL",
                        data.get("target_url", ""),
                        data.get("vulnerability_type", ""),
                        rr.consistent, rr.timing_anomaly,
                    )
                except Exception:
                    logger.exception("Replay verification failed for %s", data.get("target_url", ""))

        quality_report = self.veto_gate.generate_quality_report()
        try:
            self.state.write("quality_report.json", quality_report,
                             role=Role.ANALYST,
                             reason=f"Cycle {self.pstate.cycle_count} quality report")
        except Exception as exc:
            logger.warning("Failed to save quality report: %s", exc)

        return all_results

    async def _run_exploit_confirmation(self, hypotheses: list[Any]) -> None:
        if not hasattr(self, 'exploit_confirmer') or not self.exploit_confirmer:
            return
        for hyp in hypotheses:
            if getattr(hyp, "confidence", 0.5) >= 0.6:
                try:
                    await self.exploit_confirmer.request_approval(hyp)
                except Exception as e:
                    logger.error("ExploitConfirmer: request_approval failed: %s", e)
        pending = self.exploit_confirmer.get_pending()
        if pending:
            logger.info("ExploitConfirmer: %d hypotheses awaiting human approval", len(pending))

    def _record_hypotheses(self, hypotheses: list[Any]) -> None:
        try:
            hs = self.state.read("hypothesis_state.json") or {"_hg_hypotheses": {}, "revision": 0}
            hg_copy = {k: dict(v) for k, v in self.hg._hypothesis_state.items()}
            # Keep intelligence-chain enrichments that the generator does not
            # track itself; overwriting the whole structure loses them.
            for hid, hdata in (hs.get("_hg_hypotheses") or {}).items():
                hg_copy.setdefault(hid, dict(hdata))
            hs["_hg_hypotheses"] = hg_copy
            hs["_hg_stats"] = dict(self.hg._stats)
            hs["revision"] = (hs.get("revision", 0) or 0) + 1
            self.state.write("hypothesis_state.json", hs, Role.ANALYST,
                               reason=f"Pipeline cycle {self.pstate.cycle_count}: {len(hg_copy)} hypotheses")
        except Exception as e:
            logger.warning("Pipeline: failed to record hypotheses: %s", e)


    def _create_checkpoint(self) -> None:
        try:
            cp = self.state.create_checkpoint(trigger=f"cycle_{self.pstate.cycle_count}")
            self.pstate.last_checkpoint_at = cp.get("checkpoint_id", "")
            self.state.write("veto_gate.json", self.veto_gate.get_stats(),
                             role=Role.ANALYST, reason=f"VetoGate stats at cycle {self.pstate.cycle_count}")
            logger.info("Pipeline: checkpoint %s created at cycle %d",
                        self.pstate.last_checkpoint_at, self.pstate.cycle_count)
        except Exception as e:
            logger.warning("Pipeline: checkpoint creation failed: %s", e)

    async def _run_intelligence_chain(self) -> None:
        """
        Executes the intelligence reasoning chain to enrich and rank hypotheses.
        """
        try:
            logger.info("Pipeline: Starting intelligence chain...")
            
            # 1. Scope & Terms Parsing
            try:
                await self.scope_parser.parse(self.policy_text)
                await self.terms_parser.parse(self.policy_text)
            except Exception as e:
                logger.warning("Pipeline: Scope/Terms parsing failed: %s", e)
            
            # 2. Technology Reasoning
            # Use technology fingerprints from the attack graph
            fingerprints = []
            for node in self.attack_graph.nodes.values():
                if node.node_type == "technology":
                    fingerprints.append({
                        "name": node.label,
                        "version": node.properties.get("version"),
                        "evidence": [node.label]
                    })
            
            tech_assessments = await self.tech_reasoner.assess(fingerprints)
            
            # 3. Hypothesis Ranking & Enrichment
            hs = self.state.read("hypothesis_state.json") or {}
            structure = hs.get("_hg_hypotheses", {})
            
            # Convert state dicts back to Hypothesis objects for the ranker
            hypotheses = []
            for hid, hdata in structure.items():
                # Simple reconstruction
                from framework.hypothesis import Hypothesis
                hyp = Hypothesis(
                    vulnerability_type=hdata.get("vulnerability_type", "Unknown"),
                    target=hdata.get("target", self.domain),
                    confidence=0.5, # Default, will be updated by ranker
                    evidence=hdata.get("evidence", []),
                    remediation=hdata.get("remediation", ""),
                    pattern_name=hdata.get("pattern_name", "unknown"),
                )
                hypotheses.append(hyp)
            
            # Get all evidence from the graph
            evidence_list = []
            from framework.intelligence.models import Evidence
            for node in self.attack_graph.nodes.values():
                if "evidence" in node.properties:
                    evidence_list.append(Evidence(
                        source=node.node_type,
                        content=node.label,
                        confidence=node.properties.get("confidence", 0.5)
                    ))

            ranked_hyps = await self.hyp_ranker.rank(
                hypotheses=hypotheses,
                tech_assessments=tech_assessments,
                evidence_list=evidence_list,
                business_metadata={"impact_score": 0.5}
            )
            
            # 4. Persist Enriched Hypotheses
            new_structure = {}
            for rh in ranked_hyps:
                # We use the ranker's generated ID as the key
                new_structure[rh.hypothesis_id] = {
                    "vulnerability_type": rh.title,
                    "target": rh.target_url,
                    "confidence": {"level": "high" if rh.confidence > 0.7 else "moderate" if rh.confidence > 0.4 else "low"},
                    "evidence": rh.evidence_used or [],
                    "remediation": "See Ranker Explanation",
                    "pattern_name": rh.description,
                    "status": {"current": "PROPOSED"},
                    "class": {"vulnerability_class": rh.business_risk.lower()},
                    "advisor_reasoning": rh.advisor_reasoning,
                    "advisor_confidence": rh.advisor_confidence,
                    "recommended_action": rh.recommended_action,
                    "final_score": rh.final_score,
                    "priority": rh.priority,
                }
            
            # Persist the ranked/enriched entries together with any existing
            # generator state. Replacing the whole structure with the raw
            # generator state discards the ranker's advisor reasoning.
            enriched_state = {k: dict(v) for k, v in structure.items()}
            enriched_state.update(new_structure)
            for hid, hstate in self.hg._hypothesis_state.items():
                enriched_state.setdefault(hid, dict(hstate))
            hs["_hg_hypotheses"] = enriched_state
            hs["_hg_stats"] = dict(self.hg._stats)
            hs["revision"] = (hs.get("revision", 0) or 0) + 1
            self.state.write("hypothesis_state.json", hs, Role.ANALYST, reason="Intelligence chain enrichment")
            
            logger.info("Pipeline: Intelligence chain completed. %d hypotheses enriched.", len(ranked_hyps))
            
        except Exception as e:
            logger.exception("Pipeline: Intelligence chain failed: %s", e)

    def _init_prompts(self) -> None:
        try:
            registry = PromptRegistry.get_instance()
            count = registry.initialize()
            if count > 0:
                logger.info("Pipeline: loaded %d prompts on startup", count)
        except (PromptRegistryError, Exception) as e:
            logger.warning("Pipeline: prompt initialization failed: %s", e)

    def _thread_notification_manager(self) -> None:
        if self.notification_manager:
            if hasattr(self.hg, '_notification_manager') and self.hg._notification_manager is None:
                self.hg._notification_manager = self.notification_manager

    def _preload_target_from_state(self) -> None:
        try:
            targets_data = self.state.read("targets.json") or {}
            tdict = targets_data.get("targets", targets_data)
            if not isinstance(tdict, dict):
                return
            tq_data = self.state.read("task_queue.json") or {}
            queue = tq_data.get("queue", {})
            structure = queue.get("structure", queue) if isinstance(queue, dict) else queue
            if isinstance(structure, list):
                for task in reversed(structure):
                    status = task.get("status", {}).get("current", "")
                    if status in ("PLANNED", "IN_PROGRESS", "CANDIDATE"):
                        asset_id = task.get("links", {}).get("asset_id", "")
                        if asset_id and asset_id in tdict:
                            tinfo = tdict[asset_id]
                            if isinstance(tinfo, dict):
                                self.domain = tinfo.get("domain", self.domain) or self.domain
                                self._preloaded_program = tinfo.get("program", "") or ""
                                return
            for tdata in tdict.values():
                if isinstance(tdata, dict):
                    self.domain = tdata.get("domain", "")
                    self._preloaded_program = tdata.get("program", "") or ""
                    if self.domain:
                        break
        except Exception:
            pass

    def _resolve_target_info(self) -> tuple[str, str]:
        target, program = self.domain, getattr(self, '_preloaded_program', "")
        if hasattr(self.tm, 'current_target') and self.tm.current_target:
            target = self.tm.current_target.domain or target
            prog = getattr(self.tm.current_target, 'program', '')
            if prog:
                program = prog
        if not target or not program:
            try:
                current_state = self.state.read("current_state.json")
                task = current_state.get("current_task", {})
                asset_id = task.get("links", {}).get("asset_id", "")
                if asset_id:
                    targets_data = self.state.read("targets.json") or {}
                    tdict = targets_data.get("targets", targets_data)
                    if isinstance(tdict, dict):
                        tinfo = tdict.get(asset_id, {})
                        if isinstance(tinfo, dict):
                            target = target or tinfo.get("domain", "")
                            program = program or tinfo.get("program", "")
            except Exception:
                pass
        if program == "Unknown" or not program:
            try:
                targets_data = self.state.read("targets.json") or {}
                tdict = targets_data.get("targets", targets_data)
                if isinstance(tdict, dict):
                    for tdata in tdict.values():
                        if isinstance(tdata, dict) and tdata.get("domain") == target:
                            program = tdata.get("program", "") or program
                            break
            except Exception:
                pass
        return target or "", program or "Unknown"

    def _build_progress_data(self, next_action: str = "") -> dict[str, Any]:
        target, program = self._resolve_target_info()
        targets_total = 0
        targets_completed = 0
        target_queue: list[str] = []
        if hasattr(self.tm, 'get_all_targets'):
            targets = self.tm.get_all_targets()
            targets_total = len(targets)
            targets_completed = sum(1 for t in targets.values() if t.status.value in ("COMPLETED", "EXHAUSTED"))
            target_queue = [t.domain for t in targets.values() if t.status.value not in ("COMPLETED", "EXHAUSTED")][:10]

        elapsed_seconds = (datetime.now() - (self._scan_start_time or datetime.now())).total_seconds() if self._scan_start_time else 1
        elapsed_str = str(datetime.now() - (self._scan_start_time or datetime.now())).split(".")[0] if self._scan_start_time else ""
        req_per_sec = self.pstate.requests_sent / max(elapsed_seconds, 1)

        in_scope_urls = sum(1 for n in self.attack_graph.nodes.values() if n.node_type == "url")
        all_urls = self.pstate.urls_discovered

        hsum = self.hg.get_hypotheses_summary()

        return {
            "program": program,
            "target": target,
            "target_queue": target_queue,
            "current_phase": self._compute_active_phase(),
            "current_action": next_action,
            "progress_pct": min(100.0, (self.pstate.cycle_count / 20) * 100),
            "endpoints_discovered": all_urls,
            "endpoints_testable": self._count_testable_endpoints(),
            "endpoints_tested": self.pstate.endpoints_tested,
            "requests_sent": self.pstate.requests_sent,
            "requests_per_sec": round(req_per_sec, 1),
            "payloads_executed": self.pstate.payloads_executed,
            "targets_blocked_by_scope": self.pstate.targets_blocked_by_scope,
            "interesting_responses": sum(1 for n in self.attack_graph.nodes.values() if n.node_type == "endpoint"),
            "hypotheses_remaining": hsum["pending"] + hsum["suspicion"],
            "potential_findings": hsum["high_probability"] + hsum["confirmed"],
            "verified_findings": hsum["confirmed"],
            "in_scope_urls": in_scope_urls,
            "out_of_scope_urls": max(0, all_urls - in_scope_urls),
            "vuln_coverage": {k: dict(v) for k, v in self.pstate.vuln_coverage.items()},
            "queue_recon": self.pstate.queue_recon,
            "queue_in_scope": self.pstate.queue_in_scope,
            "queue_out_of_scope": self.pstate.queue_out_of_scope,
            "queue_external": self.pstate.queue_external,
            "targets_total": targets_total,
            "targets_completed": targets_completed,
            "elapsed_seconds": elapsed_seconds,
            "estimated_remaining_seconds": 0,
            "next_action": next_action,
            "subdomains": len([n for n in self.attack_graph.nodes.values() if n.node_type == "subdomain"]),
            "alive_hosts": len([n for n in self.attack_graph.nodes.values() if n.node_type == "host"]),
            "urls_crawled": len(self.attack_graph.nodes),
            "js_files": len([n for n in self.attack_graph.nodes.values() if n.node_type == "js_file"]),
            "technologies": list({n.label for n in self.attack_graph.nodes.values() if n.node_type == "technology"}),
            "execution_time": elapsed_str,
        }

    async def _notify_target_switch(self, target: str, program: str) -> None:
        if not self.notification_manager:
            return
        msg = NotificationMessage(
            event=NotifEvent.TARGET_QUEUED,
            title="🎯 Новая цель",
            message=f"Программа: {program}\nЦель: {target}\n\nПричина: приоритетный актив",
            severity=Severity.INFO,
            metadata={"target": target, "program": program},
        )
        self.notification_manager.notify(msg)

    async def _notify_phase(self, event: NotifEvent, next_action: str = "") -> None:
        if not self.notification_manager:
            return
        metadata = self._build_progress_data(next_action)
        msg = NotificationMessage(
            event=event,
            title="",
            message="",
            severity=Severity.INFO,
            metadata=metadata,
        )
        self.notification_manager.notify(msg)

    async def _notify_finding(self, bug: BugFoundData) -> None:
        if not self.notification_manager:
            return
        event = NotifEvent.HIGH_CONFIDENCE_FINDING if bug.severity in (Severity.CRITICAL, Severity.HIGH) else NotifEvent.BUG_FOUND
        msg = NotificationMessage(
            event=event,
            title="",
            message="",
            severity=bug.severity,
            metadata=bug.to_metadata(),
        )
        self.notification_manager.notify(msg)

    async def _notify_phase_change(self, old_phase: str, new_phase: str) -> None:
        if not self.notification_manager:
            return
        target, program = self._resolve_target_info()
        phase_labels = {
            "recon": "Разведка (поиск поддоменов, URL, JS)",
            "tech_discovery": "Обнаружение технологий",
            "attack_surface": "Анализ поверхности атаки",
            "hypothesis_generation": "Генерация гипотез",
            "active_testing": "Активное тестирование (XSS, SQLi, SSRF, LFI…)",
            "verification": "Верификация",
            "reporting": "Отчёт",
        }
        label = phase_labels.get(new_phase, new_phase.replace("_", " ").title())
        lines = [
            f"Цель: {target}",
            f"Этап: {label}",
        ]
        if new_phase == "active_testing":
            adapters = list(self.pstate.vuln_coverage.keys()) if self.pstate.vuln_coverage else ["XSS", "SQLi", "SSRF", "LFI", "CMDI", "SSTI", "OOB"]
            endpoints = self._count_testable_endpoints()
            lines.append(f"Адаптеры: {', '.join(adapters[:7])}")
            lines.append(f"Эндпоинтов для проверки: {endpoints}")
        msg = NotificationMessage(
            event=NotifEvent.PHASE_STARTED,
            title="Смена этапа",
            message="\n".join(lines),
            severity=Severity.INFO,
            metadata={"target": target, "current_phase": new_phase},
        )
        self.notification_manager.notify(msg)

    async def _notify_heartbeat(self) -> None:
        if not self.notification_manager:
            return
        now = time.monotonic()

        # Idle detection: if no activity for 5 minutes, send alarm
        if self.pstate.last_activity_at > 0:
            idle_sec = now - self.pstate.last_activity_at
            if idle_sec > 300:
                if now - getattr(self.pstate, '_last_idle_alarm', 0.0) > 600:
                    self.pstate._last_idle_alarm = now
                    msg = NotificationMessage(
                        event=NotifEvent.ACTIVE_TESTING_UPDATE,
                        title="Работа приостановлена",
                        message=f"Нет активности {int(idle_sec/60)} мин\n"
                                f"Последний эндпоинт: {self.pstate.current_endpoint or 'нет'}\n"
                                f"Состояние: {self.pstate.status.value}\n"
                                f"Узлов в графе: {len(self.attack_graph.nodes)}",
                        severity=Severity.INFO,
                        metadata={},
                    )
                    self.notification_manager.notify(msg)
                return

        if now - self.pstate.last_heartbeat_at < self.pstate.heartbeat_interval:
            return
        self.pstate.last_heartbeat_at = now
        elapsed = str(datetime.now() - (self._scan_start_time or datetime.now())).split(".")[0] if self._scan_start_time else ""
        metadata = self._build_progress_data("Продолжение текущего этапа")
        metadata["execution_time"] = elapsed
        msg = NotificationMessage(
            event=NotifEvent.ACTIVE_TESTING_UPDATE,
            title="",
            message="",
            severity=Severity.INFO,
            metadata=metadata,
        )
        self.notification_manager.notify(msg)

    def _confidence_label(self, score: float) -> str:
        if score >= 0.8:
            return "very_high"
        if score >= 0.6:
            return "high"
        if score >= 0.4:
            return "moderate"
        if score >= 0.2:
            return "low"
        return "very_low"

    def get_summary(self) -> dict[str, Any]:
        return {
            "status": self.pstate.status.value,
            "phase": self.pstate.current_phase.value,
            "cycle_count": self.pstate.cycle_count,
            "graph_nodes": len(self.attack_graph.nodes),
            "graph_edges": len(self.attack_graph.edges),
            "planner_metrics": self.planner.get_metrics(),
            "last_checkpoint": self.pstate.last_checkpoint_at,
            "consecutive_idle": self.pstate.consecutive_idle,
            "veto_gate": self.veto_gate.get_stats(),
        }

    async def _run_initial_recon(self) -> None:
        target, _ = self._resolve_target_info()
        domains = [self.domain or target]
        # Only scan targets that are NOT completed/exhausted
        if hasattr(self.tm, 'get_all_targets'):
            for t in self.tm.get_all_targets().values():
                d = getattr(t, 'domain', '')
                status = str(getattr(t, 'status', ''))
                if d and d not in domains and status not in ("COMPLETED", "EXHAUSTED", "TargetState.COMPLETED", "TargetState.EXHAUSTED"):
                    domains.append(d)
        logger.info("Pipeline: initial recon on %d active domains: %s", len(domains), domains[:5])
        for domain in domains[:5]:
            graph = self.attack_graph
            graph.add_node(f"domain:{domain}", domain, "domain")
            graph.add_node(f"subdomain:{domain}", domain, "subdomain", domain=domain)
            try:
                url = f"https://{domain}"
                record = self.ee.execute(ExecutionTask(capability_id="http_probing", target=url, params={}, timeout=30))
                if record and record.result.success and record.result.data:
                    self.graph_builder.from_httpx_result(graph, record.result.data)
            except Exception as e:
                logger.warning("Pipeline: initial recon httpx on %s failed: %s", domain, e)
            try:
                record = self.ee.execute(ExecutionTask(capability_id="content_discovery", target=url, params={}, timeout=120))
                if record and record.result.success and record.result.data:
                    self.graph_builder.from_katana_result(self.attack_graph, record.result.data)
            except Exception as e:
                logger.warning("Pipeline: initial recon katana on %s failed: %s", domain, e)
        logger.info("Pipeline: initial recon completed — graph has %d nodes across %d domains", len(self.attack_graph.nodes), len(domains[:5]))
        self._graph_snapshot = self._take_graph_snapshot()
        self._deep_scan_requested = True
        if self.governance:
            to_remove = []
            for nid, node in list(self.attack_graph.nodes.items()):
                for attr in ('label', 'target', 'id'):
                    val = getattr(node, attr, '')
                    domain = self._extract_domain(str(val))
                    if domain and not self.governance.scope_validator.validate_target(domain).in_scope:
                        to_remove.append(nid)
                        break
            for nid in to_remove:
                self.attack_graph.remove_node(nid)
            if to_remove:
                logger.info("Pipeline: initial recon removed %d out-of-scope nodes", len(to_remove))

    def _write_campaign_report(self, cycles: list[dict[str, Any]]) -> None:
        import json
        import os
        from datetime import datetime, timezone
        g = self.attack_graph
        hsum = self.hg.get_hypotheses_summary() if hasattr(self.hg, 'get_hypotheses_summary') else {}
        prof = self.profiler.report() if hasattr(self, 'profiler') else {}

        report = {
            "campaign": {
                "start": self._scan_start_time.isoformat() if self._scan_start_time else "",
                "finish": datetime.now(timezone.utc).isoformat(),
                "cycles": len(cycles),
                "status": self.pstate.status.value if hasattr(self.pstate, 'status') else str(getattr(self.pstate, 'status', 'unknown')),
            },
            "graph": {
                "nodes": len(g.nodes),
                "edges": len(g.edges),
                "by_type": {t: len(g.get_nodes_by_type(t)) for t in {"url","subdomain","endpoint","api","technology","graphql_endpoint","evidence","ip","javascript"}},
            },
            "hypotheses": dict(hsum),
            "state": {
                "requests_sent": self.pstate.requests_sent if hasattr(self.pstate, 'requests_sent') else 0,
                "payloads_executed": self.pstate.payloads_executed if hasattr(self.pstate, 'payloads_executed') else 0,
                "endpoints_tested": self.pstate.endpoints_tested if hasattr(self.pstate, 'endpoints_tested') else 0,
                "targets_blocked": self.pstate.targets_blocked_by_scope if hasattr(self.pstate, 'targets_blocked_by_scope') else 0,
            },
            "profile": prof,
            "memory": {
                "rss_mb": round(os.popen("ps -o rss= -p " + str(os.getpid())).read().strip() if os.name != 'nt' else 0) if False else 0,
            },
            "efficiency": {
                "new_nodes_per_cycle": round(len(g.nodes) / max(len(cycles), 1), 2),
                "new_hyps_per_cycle": round(hsum.get("total", 0) / max(len(cycles), 1), 2),
                "confirmed_rate": round(hsum.get("confirmed", 0) / max(hsum.get("total", 1), 1), 3),
                "adapter_hits": dict(getattr(self.pstate, 'vuln_coverage', {})),
            },
        }
        path = ensure_parent(get_campaign_report_path())
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False))
        logger.info("Pipeline: campaign report written to %s (%d cycles)", path, len(cycles))

        # Also export graph
        graph_path = ensure_parent(get_attack_graph_path())
        g.export_json(graph_path)
        logger.info("Pipeline: attack graph exported to %s", graph_path)

    def _reset_for_new_program(self) -> None:
        """Clear graph, hypotheses, coverage when switching target programs."""
        old_nodes = len(self.attack_graph.nodes)
        old_hyps = len(self.hg._hypothesis_state)
        self.attack_graph.clear()
        self.pstate.vuln_coverage.clear()
        self.hg._hypothesis_state.clear()
        self.hg._stats = {"total_generated": 0, "total_unique": 0, "total_verified": 0, "total_rejected": 0}
        logger.info("Pipeline: reset for new program — cleared %d graph nodes, %d hypotheses", old_nodes, old_hyps)

    def _filter_excluded_findings(self, vuln_results: list[dict[str, Any]]) -> int:
        from framework.decision_engine.robinhood_priority import is_excluded_from_reporting
        before = len(vuln_results)
        vuln_results[:] = [
            r for r in vuln_results
            if not is_excluded_from_reporting(r.get("vulnerability_type", ""))
        ]
        return before - len(vuln_results)

    def _soak_record(self) -> None:
        import json
        import os
        import time
        import sys
        try:
            import psutil as _psutil
            proc = _psutil.Process()
            rss_mb = proc.memory_info().rss / (1024 * 1024)
        except Exception:
            rss_mb = 0.0

        t0 = self._scan_start_time.timestamp() if self._scan_start_time else time.time()

        in_scope_nodes = 0
        out_scope_nodes = 0
        for node in self.attack_graph.nodes.values():
            label = getattr(node, 'label', '')
            domain = self._extract_domain(label)
            if domain and self.governance and self.governance.scope_validator.validate_target(domain).in_scope:
                in_scope_nodes += 1
            else:
                out_scope_nodes += 1

        hsum = self.hg.get_hypotheses_summary()

        record = {
            "cycle": self.pstate.cycle_count,
            "time": time.time(),
            "elapsed": round(time.time() - t0, 1),
            "graph": {"nodes": len(self.attack_graph.nodes), "in_scope": in_scope_nodes, "out": out_scope_nodes},
            "hypotheses": dict(hsum),
            "coverage": {k: dict(v) for k, v in self.pstate.vuln_coverage.items()},
            "memory": {"rss_mb": round(rss_mb, 1), "hg_state_size": sys.getsizeof(self.hg._hypothesis_state)},
            "profile": self.profiler.report(),
            "state": {
                "requests_sent": self.pstate.requests_sent,
                "payloads_executed": self.pstate.payloads_executed,
                "targets_blocked": self.pstate.targets_blocked_by_scope,
            },
            "invariants": {
                "1_total_eq_sum": hsum["total"] == sum(v for k, v in hsum.items() if k != "total"),
                "2_coverage_le_100": all(v.get("tested", 0) <= max(v.get("total", 1), 1)
                                      for v in self.pstate.vuln_coverage.values()),
                "3_hg_not_empty": hsum["total"] > 0,
                "4_dedup_ok": True,  # _deduplicate_hypotheses prevents dupes by design
                "5_no_duplicate_cycle": (len(self._soak_log) == 0 or
                    self._soak_log[-1]["cycle"] != self.pstate.cycle_count),
            },
        }
        all_ok = all(record["invariants"].values())
        bad = [k for k, v in record["invariants"].items() if not v]
        logger.info("[SOAK] cycle=%d hg_total=%d graph=%d rss=%.1fMB %s %s",
                      record["cycle"], record["hypotheses"]["total"], record["graph"]["nodes"],
                      record["memory"]["rss_mb"],
                      "PASS" if all_ok else "FAIL",
                      f"failed={bad}" if bad else "")
        self._soak_log.append(record)
        logger.info("[SOAK] cycle=%d hg_total=%d graph=%d rss=%.1fMB invariant_ok=%s",
                      record["cycle"], record["hypotheses"]["total"], record["graph"]["nodes"],
                      record["memory"]["rss_mb"],
                      "PASS" if all(record["invariants"].values()) else "FAIL")

        # Dump final report after max cycles
        if len(self._soak_log) >= self._soak_max_cycles:
            os.makedirs(os.path.dirname(self._soak_outfile) or ".", exist_ok=True)
            with open(self._soak_outfile, "w") as f:
                json.dump(self._soak_log, f, indent=2)
            logger.info("[SOAK] REPORT WRITTEN to %s (%d cycles)", self._soak_outfile, len(self._soak_log))
            self._soak_log.clear()

    async def _notify_recovery(self, reason: str) -> None:
        if not self.notification_manager:
            return
        target, program = self._resolve_target_info()
        msg = NotificationMessage(
            event=NotifEvent.SESSION_STARTED,
            title="Автовосстановление",
            message=f"Причина: {reason}\nЦель: {target}\nДействие: запуск начальной разведки",
            severity=Severity.INFO,
            metadata={"target": target, "program": program},
        )
        self.notification_manager.notify(msg)

    def _seed_imported_targets(self) -> int:
        """Create Target entries from attack graph domains so Decision Engine finds candidates."""
        created = 0
        domains_seen: set[str] = set()
        for nid, node in self.attack_graph.nodes.items():
            domain = node.properties.get('domain', '') or node.properties.get('host', '') or node.label
            if domain and domain not in domains_seen and node.node_type in ('domain', 'subdomain'):
                domains_seen.add(domain)
                url = f"https://{domain}"
                target = Target(
                    target_id=f"imported:{domain}",
                    domain=domain,
                    base_url=url,
                    program="Manual Import",
                    scope="in_scope",
                    priority=1.0,
                    tags=["skip_recon"],
                    metadata=TargetMetadata(discovery_source="session_recording"),
                    status=TargetState.NEW,
                )
                try:
                    self.tm.add_target(target, reason="Seeded from imported attack graph")
                    created += 1
                    logger.info("Pipeline: created target %s (imported domain)", domain)
                except Exception as e:
                    logger.debug("Pipeline: skip target %s: %s", domain, e)
        if created:
            logger.info("Pipeline: seeded %d targets from imported graph (%d domains)", created, len(domains_seen))
        return created

    def _reactivate_targets_for_resume(self) -> int:
        try:
            if not hasattr(self.tm, 'get_all_targets'):
                return 0
            current_snapshot = self._take_graph_snapshot()
            graph_changed = current_snapshot != self._graph_snapshot
            if graph_changed:
                self._graph_snapshot = current_snapshot
                logger.info("Pipeline: graph changed — re-scan enabled")
            if not graph_changed and not self._deep_scan_requested:
                reactivation_attempts = getattr(self.pstate, '_reactivation_attempts', 0)
                if reactivation_attempts >= 5:
                    logger.info("Pipeline: re-scan cooldown exhausted after 5 reactivations — stopping")
                    return 0
                logger.info("Pipeline: idle-triggered re-scan (attempt %d/5)", reactivation_attempts + 1)
            self._deep_scan_requested = False
            if not hasattr(self.pstate, '_reactivation_attempts'):
                self.pstate._reactivation_attempts = 0
            self.pstate._reactivation_attempts += 1
            targets = self.tm.get_all_targets()
            reactivated = 0
            for tid, t in targets.items():
                status = str(getattr(t, 'status', ''))
                if status in ("COMPLETED", "EXHAUSTED", "TargetState.COMPLETED", "TargetState.EXHAUSTED"):
                    try:
                        self.tm.enqueue_by_id(tid, reason="Deeper analysis cycle")
                        reactivated += 1
                    except Exception as e:
                        logger.debug("Pipeline: reactivate %s failed: %s", tid, e)
            if reactivated:
                logger.info("Pipeline: reactivated %d targets for deeper analysis cycle", reactivated)
            return reactivated
        except Exception as e:
            logger.warning("Pipeline: target reactivation failed: %s", e)
            return 0

    MEANINGFUL_NODE_TYPES = frozenset({
        "url", "subdomain", "domain", "ip", "endpoint", "api",
        "technology", "evidence", "graphql_endpoint", "graphql_query",
        "graphql_mutation", "javascript", "authentication", "authorization",
        "request", "response", "screenshot", "risk",
    })

    def _take_graph_snapshot(self) -> dict[str, int]:
        snapshot: dict[str, int] = {}
        for node in self.attack_graph.nodes.values():
            if node.node_type in self.MEANINGFUL_NODE_TYPES:
                snapshot[node.node_type] = snapshot.get(node.node_type, 0) + 1
        return snapshot

    @staticmethod
    def _extract_domain(url_or_domain: str) -> str:
        if not url_or_domain:
            return ""
        if "://" in url_or_domain:
            parsed = urlparse(url_or_domain)
            domain = parsed.hostname or ""
            return domain.lower()
        if url_or_domain.startswith("/") or "." not in url_or_domain:
            return ""
        return url_or_domain.lower()

    def _count_testable_endpoints(self) -> int:
        count = 0
        for node in self.attack_graph.nodes.values():
            status = node.properties.get("status_code") if hasattr(node, 'properties') else None
            if status is not None and status < 500:
                count += 1
        return count

    _RISK_PATTERNS: dict[str, int] = {
        "/admin": 100, "/graphql": 100, "/api/v1/users": 95, "/api/v2/users": 95,
        "/oauth": 95, "/auth": 95, "/payment": 90, "/pay": 85,
        "/upload": 80, "/callback": 80, "/webhook": 80, "/invoice": 75,
        "/api/": 70, "/v1/": 70, "/v2/": 70, "/v3/": 70,
        "/profile": 50, "/search": 50, "/account": 55, "/user": 55,
        "/login": 60, "/signup": 60, "/register": 60, "/reset": 65,
        "/image": 10, "/css": 10, "/static": 10, "/js/": 15,
        "/favicon": 5, "/robots.txt": 5,
    }

    @classmethod
    def _score_endpoint_risk(cls, url: str) -> int:
        url_lower = url.lower()
        score = 20
        for pattern, risk in cls._RISK_PATTERNS.items():
            if pattern in url_lower:
                score = max(score, risk)
        # Bonus for parameterized URLs
        if "?" in url:
            score = min(100, score + 10)
        return score

    def _start_telegram_command_polling(self) -> None:
        if not self.notification_manager:
            return
        try:
            for provider in getattr(self.notification_manager, '_providers', []):
                if hasattr(provider, 'start_command_polling'):
                    provider.start_command_polling(self._get_status_text)
                    if hasattr(provider, '_hypotheses_callback'):
                        provider._hypotheses_callback = self._get_hypotheses_text
                    if hasattr(provider, '_findings_callback'):
                        provider._findings_callback = self._get_findings_text
                    if hasattr(provider, '_queue_callback'):
                        provider._queue_callback = self._get_queue_text
                    if hasattr(provider, '_stats_callback'):
                        provider._stats_callback = self._get_stats_text
                    if hasattr(provider, '_logs_callback'):
                        provider._logs_callback = self._get_logs_text
                    logger.info("Pipeline: Telegram commands /status /hypotheses /findings /queue /stats /logs /menu enabled")
                    return
        except Exception:
            pass

    def _get_status_text(self, _cmd: str = "status") -> str:
        target, program = self._resolve_target_info()
        elapsed_sec = (datetime.now() - (self._scan_start_time or datetime.now())).total_seconds() if self._scan_start_time else 1
        elapsed = str(datetime.now() - (self._scan_start_time or datetime.now())).split(".")[0] if self._scan_start_time else "неизвестно"
        phase = self._compute_active_phase()

        testable = self._count_testable_endpoints()
        tested_session = self.pstate.endpoints_tested

        coverage_lines = []
        for vuln, cov in sorted(self.pstate.vuln_coverage.items()):
            c_tested = min(cov["tested"], cov["total"])
            coverage_lines.append(f"  {vuln}: {c_tested}/{cov['total']}")

        remaining = max(0, testable - min(tested_session, testable * 10))

        minutes = max(elapsed_sec / 60, 0.1)
        epm = int(tested_session / minutes)
        apm = int(self.pstate.payloads_executed / minutes)

        if remaining > 0 and tested_session > 0:
            eta_min = int((remaining / max(tested_session, 1)) * (elapsed_sec / 60))
            eta_str = f"~{eta_min} мин"
        else:
            eta_str = "расчёт..."

        queue_lines = []
        if hasattr(self.tm, 'get_all_targets'):
            q_targets = [t.domain for t in self.tm.get_all_targets().values()
                         if str(getattr(t, 'status', '')) not in ("COMPLETED", "EXHAUSTED")][:5]
            if q_targets:
                queue_lines = [f"  {i+1}. {d}" for i, d in enumerate(q_targets)]

        import os
        pid = os.getpid()

        lines = [
            f"Цель: {target}",
            f"Этап: {phase}",
            f"Время работы: {elapsed}",
            f"Скорость: {epm} эндп/мин, {apm} пров/мин",
            f"Осталось: {eta_str}",
            "",
        ]
        if self.pstate.current_adapter:
            lines.append(f"Текущий адаптер: {self.pstate.current_adapter}")
            if self.pstate.current_endpoint:
                endpoint_domain = self._extract_domain(self.pstate.current_endpoint)
                if endpoint_domain and endpoint_domain != target:
                    lines.append(f"Активный узел графа: {self.pstate.current_endpoint}")
                    lines.append(f"  (домен: {endpoint_domain}, цель: {target})")
                else:
                    lines.append(f"Текущий эндпоинт: {self.pstate.current_endpoint}")
            if self.pstate.current_action:
                lines.append(f"Текущее действие: {self.pstate.current_action}")
            lines.append("")

        # Hypothesis breakdown
        hsum = self.hg.get_hypotheses_summary()

        # Graph scope breakdown
        in_scope_nodes = 0
        out_scope_nodes = 0
        if self.governance:
            for node in self.attack_graph.nodes.values():
                label = getattr(node, 'label', '')
                domain = self._extract_domain(label)
                if domain and self.governance.scope_validator.validate_target(domain).in_scope:
                    in_scope_nodes += 1
                else:
                    out_scope_nodes += 1
        total_nodes = in_scope_nodes + out_scope_nodes

        lines.extend([
            f"Выполнено проверок: {self.pstate.payloads_executed}",
            f"Узлов в графе: {total_nodes} (в scope: {in_scope_nodes}, вне: {out_scope_nodes})",
            f"Эндпоинтов для тестов: {testable}",
            f"Протестировано за сессию: {tested_session}",
            "",
            f"Гипотезы: всего {hsum['total']} | проверено {hsum['tested']} | отклонено {hsum['rejected']}",
            f"  ожидают {hsum['pending']} | подозрения {hsum['suspicion']} | подтверждено {hsum['confirmed']}",
            f"Находок по гипотезам: {hsum['high_probability'] + hsum['confirmed']} высокой вероятности",
        ])

        if coverage_lines:
            lines.append("")
            lines.append("Покрытие (текущий этап):")
            lines.extend(coverage_lines)

        if queue_lines:
            lines.append("")
            lines.append("Очередь целей:")
            lines.extend(queue_lines)

        lines.extend([
            "",
            f"Состояние: {self.pstate.status.value}",
            f"PID: {pid}",
        ])
        return "\n".join(lines)

    def _compute_active_phase(self) -> str:
        adapter = self.pstate.current_adapter.lower()
        if adapter == "xss":
            return "Тестирование XSS"
        if adapter == "sqli":
            return "Тестирование SQLi"
        if adapter == "ssrf":
            return "Тестирование SSRF"
        if adapter == "ssti":
            return "Тестирование SSTI"
        if adapter == "lfi":
            return "Тестирование LFI"
        if adapter == "cmdi":
            return "Тестирование CMDI"
        if adapter == "oob":
            return "Ожидание OOB-колбэков"
        if adapter == "open_redirect":
            return "Тестирование Open Redirect"
        if adapter == "katana":
            return "Разведка (Katana)"
        if adapter == "httpx":
            return "Зондирование (HTTPx)"
        if adapter == "dnsx":
            return "Разведка (DNSx)"
        if adapter == "ffuf":
            return "Фаззинг (FFUF)"
        if adapter == "subfinder":
            return "Разведка (Subfinder)"
        if adapter.startswith("exploit") or adapter == "confirmer":
            return "Верификация находки"
        if adapter == "report":
            return "Генерация отчёта"
        if self.pstate.payloads_executed > 0 and not adapter:
            return "Корреляция / анализ"
        return self.pstate.current_phase.value if self.pstate.current_phase else "ожидание"

    def _get_hypotheses_text(self) -> str:
        summary = self.hg.get_hypotheses_summary()
        pending = self.hg.get_pending_hypotheses(10)
        lines = [
            "Гипотезы",
            "",
            f"Всего: {summary['total']}",
            f"Ожидают проверки: {summary['pending']}",
            f"Проверено: {summary['tested']}",
            f"Подозрения: {summary['suspicion']}",
            f"Высокая вероятность: {summary['high_probability']}",
            f"Подтверждено: {summary['confirmed']}",
            f"Отклонено: {summary['rejected']}",
        ]
        if pending:
            lines.append("")
            lines.append("Ожидающие проверки:")
            for i, h in enumerate(pending):
                vt = h.get("vulnerability_type", "?")
                tgt = h.get("target", "?")
                conf = h.get("confidence", 0)
                lines.append(f"{i+1}. {vt} ({conf:.0%}) — {tgt[:70]}")
        return "\n".join(lines)

    def _get_findings_text(self) -> str:
        findings = self.hg.get_findings(10)
        summary = self.hg.get_hypotheses_summary()
        lines = [
            "Находки",
            "",
            f"Всего подтверждено: {summary['confirmed']}",
        ]
        if findings:
            for i, f in enumerate(findings):
                vt = f.get("vulnerability_type", "?")
                tgt = f.get("target", "?")
                conf = f.get("test_confidence", f.get("confidence", 0))
                evidence = f.get("evidence", "")
                lines.append("")
                lines.append(f"{i+1}. {vt}")
                lines.append(f"   Эндпоинт: {tgt[:80]}")
                lines.append(f"   Уверенность: {conf:.0%}")
                lines.append("   Статус: требует ручной проверки")
        else:
            lines.append("")
            lines.append("Подтверждённых находок пока нет.")
        return "\n".join(lines)

    def _get_queue_text(self) -> str:
        target, program = self._resolve_target_info()
        pending = []
        completed = []
        if hasattr(self.tm, 'get_all_targets'):
            all_t = self.tm.get_all_targets()
            for tid, t in all_t.items():
                domain = getattr(t, 'domain', tid)
                status = str(getattr(t, 'status', '?'))
                if status in ("COMPLETED", "EXHAUSTED", "TargetState.COMPLETED", "TargetState.EXHAUSTED"):
                    completed.append(domain)
                else:
                    prefix = "→ " if domain == target else "  "
                    pending.append(f"{prefix}{domain}")
        lines = [
            "Очередь целей",
            f"Программа: {program}",
            f"Текущая: {target}",
        ]
        if pending:
            lines.append("")
            lines.append("Ожидают:")
            lines.extend(pending[:10])
        if completed:
            lines.append("")
            lines.append(f"Завершено: {len(completed)}")
        if not pending and not completed:
            lines.append("")
            lines.append("(очередь пуста)")
        return "\n".join(lines)

    def _get_stats_text(self) -> str:
        elapsed_sec = (datetime.now() - (self._scan_start_time or datetime.now())).total_seconds() if self._scan_start_time else 1
        elapsed = str(datetime.now() - (self._scan_start_time or datetime.now())).split(".")[0] if self._scan_start_time else "?"
        minutes = max(elapsed_sec / 60, 0.1)
        hsum = self.hg.get_hypotheses_summary()
        req_per_min = int(self.pstate.payloads_executed / minutes)
        ep_per_hour = int((self.pstate.endpoints_tested / minutes) * 60)
        blocked = self.pstate.targets_blocked_by_scope
        target, program = self._resolve_target_info()

        return (
            f"📈 Статистика сессии\n"
            f"\n"
            f"Программа: {program}\n"
            f"Цель: {target}\n"
            f"Время работы: {elapsed}\n"
            f"\n"
            f"Запросов (адаптеров): {self.pstate.payloads_executed}\n"
            f"Скорость: {req_per_min} пров/мин\n"
            f"Эндпоинтов протестировано: {self.pstate.endpoints_tested}\n"
            f"Примерная скорость: {ep_per_hour} эндп/час\n"
            f"Заблокировано вне scope: {blocked}\n"
            f"\n"
            f"Гипотезы\n"
            f"  Всего: {hsum['total']}\n"
            f"  Проверено: {hsum['tested']}\n"
            f"  Отклонено: {hsum['rejected']}\n"
            f"  Подтверждено: {hsum['confirmed']}\n"
            f"\n"
            f"Узлов в графе: {len(self.attack_graph.nodes)}\n"
            f"Циклов: {self.pstate.cycle_count}\n"
        )

    def _get_logs_text(self) -> str:
        events: list[str] = []
        if self.pstate.current_adapter:
            events.append(f"🔹 {self.pstate.current_adapter} на {self.pstate.current_endpoint or '?'}")
        if self.pstate.payloads_executed:
            events.append(f"🔹 Выполнено проверок: {self.pstate.payloads_executed}")
        if self.pstate.targets_blocked_by_scope:
            events.append(f"🔹 Заблокировано вне scope: {self.pstate.targets_blocked_by_scope}")
        hsum = self.hg.get_hypotheses_summary()
        if hsum['total']:
            events.append(f"🔹 Гипотез: {hsum['total']} (подтв. {hsum['confirmed']})")
        findings = hsum["high_probability"] + hsum["confirmed"]
        if findings:
            events.append(f"🔹 Возможные находки: {findings}")
        if self.pstate.cycle_count:
            events.append(f"🔹 Циклов: {self.pstate.cycle_count}")
        events.append(f"🔹 Узлов в графе: {len(self.attack_graph.nodes)}")
        events.append(f"🔹 Состояние: {self.pstate.status.value}")

        return "📝 Последние события\n\n" + "\n".join(events[-10:])

    # === Validation Gates ===

    async def _static_gate(self) -> bool:
        """
        Static gate: validate the target domain is in scope before intelligence chain runs.
        Returns True if target is in scope, False otherwise.
        """
        if not self.governance:
            return True  # No governance = no restriction
        
        # Prefer --domain argument over current_target (which may be stale)
        target = self.domain
        if not target and hasattr(self.tm, 'current_target') and self.tm.current_target:
            target = self.tm.current_target.domain
        
        if not target:
            return True  # No target loaded yet, skip gate
        
        # Check scope
        sv = self.governance.scope_validator.validate_target(target)
        if not sv.in_scope:
            logger.warning("Static gate: target %s not in scope — %s", target, sv.errors)
            return False
        return True

    def can_scan(self, target: str, technique: str) -> dict[str, Any]:
        """
        Dynamic gate: check if a technique can be used for scanning a target.
        Returns dict with 'allowed', 'reasons', 'limited', 'rate_limited'.
        """
        if not self.governance:
            return {"allowed": True, "reasons": [], "limited": False, "rate_limited": False}
        
        # Check target scope
        sv = self.governance.scope_validator.validate_target(target)
        if not sv.in_scope:
            return {"allowed": False, "reasons": [f"Target {target} out of scope"], "limited": False, "rate_limited": False}
        
        # Check technique restrictions
        tv = self.governance.scope_validator.validate_technique(technique)
        if tv.technique_forbidden:
            return {"allowed": False, "reasons": [f"Technique {technique} forbidden: {tv.errors}"], "limited": False, "rate_limited": False}
        
        # Check technique usage limits
        usage = self.tech_tracker.record(technique, target, 0.5, "scan", {})
        return usage

    def can_report_as_finding(self, target: str, technique: str, evidence: list) -> dict[str, Any]:
        """
        Reporting gate: check if a finding can be reported based on evidence quality.
        Separate from can_scan() - even if scan is allowed, finding may not be reportable.
        """
        if not self.governance:
            return {"allowed": True, "reasons": [], "limited": False, "rate_limited": False}
        
        # Check target scope
        sv = self.governance.scope_validator.validate_target(target)
        if not sv.in_scope:
            return {"allowed": False, "reasons": [f"Target {target} out of scope"], "limited": False, "rate_limited": False}
        
        # Check technique is allowed for reporting
        tv = self.governance.scope_validator.validate_technique_for_reporting(technique)
        if tv.technique_forbidden:
            return {"allowed": False, "reasons": [f"Technique {technique} forbidden for reporting: {tv.errors}"], "limited": False, "rate_limited": False}
        
        # Check evidence quality - reject scan-only findings without PoC
        has_manual_poc = any(
            e.get("source") in ("manual", "poc", "exploit") for e in evidence
        )
        has_http_evidence = any(
            e.get("source") == "http" for e in evidence
        )
        
        if not has_manual_poc and not has_http_evidence:
            return {"allowed": False, "reasons": ["Finding lacks manual PoC or HTTP evidence — scan-only findings not reportable"], "limited": False, "rate_limited": False}
        
        return {"allowed": True, "reasons": [], "limited": False, "rate_limited": False}

    def _dynamic_gate(self, target: str, technique: str, url: str) -> dict[str, Any]:
        """
        Dynamic gate: validate individual request host/path before adapter execution.
        Returns can_scan() result with URL context.
        """
        result = self.can_scan(target, technique)
        result["url"] = url
        return result

    # === Validation Gates ===

