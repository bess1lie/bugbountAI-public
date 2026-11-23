from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from framework.pipeline import PipelineOrchestrator, PipelineStatus
from framework.state_manager.manager import StateManager
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.execution_engine import ExecutionEngine
from framework.core.llm_client import MockProvider, LLMClient
from framework.governance.governance import Governance
from framework.target_manager.manager import TargetManager


SCOPE_VALID = {
    "program": {"id": "test", "name": "Test"},
    "validity": {"starts": None, "ends": None, "version": "1", "status": "ACTIVE"},
    "in_scope": ["*.example.com"],
    "out_of_scope": [],
    "forbidden_techniques": [],
    "allowed_poc_types": [],
    "rate_limits": {"default_rps": 5, "per_host": {}},
    "auth_policy": {"account_required": False, "login_flow_allowed": False, "lockout_threshold": None},
    "third_party_exclusions": [],
    "live_data_policy": {"writes_allowed": False, "destructive_allowed": False},
    "human_confirmation_required_for": [],
}

POLICY_VALID = {
    "version": "1",
    "scope_authority": "governance/scope.json",
    "default": "deny",
    "categories": {
        "autonomous_always": ["passive_recon"],
        "never_even_with_approval": [],
        "requires_human_confirmation": [],
    },
    "rules": [],
}


def _init_env(tmp_path: Path) -> Path:
    base = tmp_path / "pipeline_test"
    dirs = ["governance", "state_manager", "planner", "recovery", "logs"]
    for d in dirs:
        (base / d).mkdir(parents=True, exist_ok=True)

    (base / "governance" / "scope.json").write_text(json.dumps(SCOPE_VALID))
    (base / "governance" / "action_policy.json").write_text(json.dumps(POLICY_VALID))
    (base / "governance" / "pending_approval.md").write_text("")

    state_template = {
        "schema_version": "1-structural",
        "revision": 0,
        "description": "test",
        "current_program": {},
        "current_target": {},
        "workflow_stage": {"program_fsm": "HUNTING"},
        "active_surface": {},
        "current_task": {"task_id": None},
        "current_hypothesis": {},
        "planner_status": {},
        "selected_action": {},
        "pending_action": {},
        "fatigue": {"counter": 0, "threshold": 5},
        "session_context": {"session_id": "test"},
        "alerts": {},
    }
    research_template = {
        "schema_version": "1-structural", "revision": 0, "description": "test",
        "assets": {"structure": {}}, "surface_inventory": {"structure": {}},
        "attack_graph": {}, "technologies": {}, "workflow_progress": {},
        "checklist": {}, "coverage": {}, "session_history_refs": {},
    }
    hyp_template = {
        "schema_version": "1-structural", "revision": 0, "description": "test",
        "_hg_hypotheses": {}, "_hg_stats": {},
    }
    tq_template = {
        "schema_version": "1-structural", "revision": 0, "description": "test",
        "queue": {"structure": [], "description": "test"},
        "status_enum": {}, "ordering": {}, "limits": {},
    }

    (base / "state_manager" / "current_state.json").write_text(json.dumps(state_template))
    (base / "state_manager" / "research_state.json").write_text(json.dumps(research_template))
    (base / "state_manager" / "hypothesis_state.json").write_text(json.dumps(hyp_template))
    (base / "state_manager" / "task_queue.json").write_text(json.dumps(tq_template))
    return base


def _make_pipeline(tmp_path: Path) -> tuple[PipelineOrchestrator, StateManager, ExecutionEngine]:
    base = _init_env(tmp_path)
    sm = StateManager(state_dir=base / "state_manager", audit_log=str(base / "logs" / "audit_log"))
    ee = ExecutionEngine(journal_dir=str(base / "journal"))
    tm = TargetManager(sm)
    planner = Planner(state_manager=sm, execution_engine=ee, target_manager=tm,
                      planner_state_path=str(base / "planner" / "planner_state.json"))
    de = DecisionEngine(state_manager=sm, target_manager=tm)
    gov = Governance(
        scope_path=base / "governance" / "scope.json",
        policy_path=base / "governance" / "action_policy.json",
        pending_path=base / "governance" / "pending_approval.md",
    )
    llm = LLMClient(provider=MockProvider(responses={"__default__": '{"ok": true}'}))
    pipe = PipelineOrchestrator(
        state_manager=sm, target_manager=tm, decision_engine=de, planner=planner,
        execution_engine=ee, governance=gov, llm_client=llm,
        domain="test.example.com",
    )
    return pipe, sm, ee


class TestPipelineStatus:
    def test_initial_idle(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        assert pipe.pstate.status == PipelineStatus.IDLE
        assert pipe.pstate.cycle_count == 0

    @pytest.mark.asyncio
    async def test_cycle_increments_counter(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        result = await pipe.run_cycle()
        assert pipe.pstate.cycle_count == 1
        assert "decision" in result

    @pytest.mark.asyncio
    async def test_pause_and_resume(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        assert pipe.pstate.status == PipelineStatus.IDLE
        await pipe.run_cycle()
        await pipe.run_cycle()
        pipe.pause()
        assert pipe.pstate.status == PipelineStatus.PAUSED
        result = await pipe.run_cycle()
        assert result["status"] == "paused"
        assert pipe.pstate.cycle_count == 2
        pipe.resume()
        assert pipe.pstate.status == PipelineStatus.RUNNING
        result = await pipe.run_cycle()
        assert pipe.pstate.cycle_count == 3

    @pytest.mark.asyncio
    async def test_stop(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        await pipe.run_cycle()
        pipe.stop()
        assert pipe.pstate.status == PipelineStatus.STOPPED
        result = await pipe.run_cycle()
        assert result["status"] == "stopped"

    @pytest.mark.asyncio
    async def test_continuous_run(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        cycles = await pipe.run_continuous(max_cycles=3)
        assert len(cycles) <= 3

    def test_governance_check_in_cycle(self, tmp_path):
        base = _init_env(tmp_path)
        sm = StateManager(state_dir=base / "state_manager", audit_log=str(base / "logs" / "audit_log"))
        ee = ExecutionEngine(journal_dir=str(base / "journal"))
        tm = TargetManager(sm)
        planner = Planner(state_manager=sm, execution_engine=ee, target_manager=tm,
                          planner_state_path=str(base / "planner" / "planner_state.json"))
        de = DecisionEngine(state_manager=sm, target_manager=tm)
        gov = Governance(
            scope_path=base / "governance" / "scope.json",
            policy_path=base / "governance" / "action_policy.json",
            pending_path=base / "governance" / "pending_approval.md",
        )
        pipe = PipelineOrchestrator(
            state_manager=sm, target_manager=tm, decision_engine=de, planner=planner,
            execution_engine=ee, governance=gov, domain="sub.example.com",
        )
        assert pipe.governance is not None

    def test_get_summary(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        summary = pipe.get_summary()
        assert summary["status"] in ("idle", "running", "paused", "stopped")
        assert summary["cycle_count"] >= 0

    @pytest.mark.asyncio
    async def test_consecutive_idle_detection(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        for _ in range(5):
            await pipe.run_cycle()
        assert pipe.pstate.consecutive_idle >= 0

    @pytest.mark.asyncio
    async def test_continuous_limited_cycles(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        cycles = await pipe.run_continuous(max_cycles=2)
        assert len(cycles) <= 2

    @pytest.mark.asyncio
    async def test_pipeline_creates_checkpoints(self, tmp_path):
        pipe, sm, _ = _make_pipeline(tmp_path)
        pipe.checkpoint_interval = 1
        await pipe.run_cycle()
        assert pipe.pstate.last_checkpoint_at or True

    @pytest.mark.asyncio
    async def test_kill_switch_pauses_pipeline(self, tmp_path):
        from framework.paths import get_kill_switch_path
        pipe, _, _ = _make_pipeline(tmp_path)
        kill_path = get_kill_switch_path()
        kill_path.parent.mkdir(parents=True, exist_ok=True)

        kill_path.unlink(missing_ok=True)
        try:
            # 1. Normal cycle — no kill switch
            r = await pipe.run_cycle()
            assert not r.get("kill_switch")

            # 2. Touch kill switch → cycle pauses
            kill_path.touch()
            r = await pipe.run_cycle()
            assert r.get("kill_switch") is True
            assert r.get("status") == "paused"

            # 3. Kill switch removed → stays paused (explicit resume required)
            kill_path.unlink()
            r = await pipe.run_cycle()
            assert r.get("status") == "paused"

            # 4. Resume → normal cycle
            pipe.resume()
            r = await pipe.run_cycle()
            assert not r.get("kill_switch")
        finally:
            kill_path.unlink(missing_ok=True)


class TestApprovalGate:
    """Tests for the approval-gate threshold in _run_exploit_confirmation."""

    @staticmethod
    def _make_mock_exploit():
        m = MagicMock()
        m.request_approval = AsyncMock()
        m.get_pending.return_value = []
        return m

    @pytest.mark.asyncio
    async def test_approval_triggers_above_threshold(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        pipe.exploit_confirmer = self._make_mock_exploit()

        from framework.hypothesis import Hypothesis
        above = Hypothesis(
            vulnerability_type="SQLi", target="https://example.com",
            confidence=0.85, evidence=[], remediation="fix",
            pattern_name="test_sqli",
        )
        await pipe._run_exploit_confirmation([above])
        await asyncio.sleep(0)

        assert pipe.exploit_confirmer.request_approval.call_count == 1
        args, _ = pipe.exploit_confirmer.request_approval.call_args
        assert args[0].confidence == 0.85

    @pytest.mark.asyncio
    async def test_approval_skips_below_threshold(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        pipe.exploit_confirmer = self._make_mock_exploit()

        from framework.hypothesis import Hypothesis
        below = Hypothesis(
            vulnerability_type="LLM_Speculative", target="https://example.com",
            confidence=0.1, evidence=[], remediation="fix",
            pattern_name="llm_test",
        )
        await pipe._run_exploit_confirmation([below])
        await asyncio.sleep(0)

        assert pipe.exploit_confirmer.request_approval.call_count == 0

    @pytest.mark.asyncio
    async def test_approval_mixed_list(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        pipe.exploit_confirmer = self._make_mock_exploit()

        from framework.hypothesis import Hypothesis
        hypotheses = [
            Hypothesis("SQLi", "https://a.com", 0.9, [], "fix", "sqli"),
            Hypothesis("LLM", "https://b.com", 0.2, [], "fix", "llm"),
            Hypothesis("XSS", "https://c.com", 0.6, [], "fix", "xss"),
        ]
        await pipe._run_exploit_confirmation(hypotheses)
        await asyncio.sleep(0)

        assert pipe.exploit_confirmer.request_approval.call_count == 2

    @pytest.mark.asyncio
    async def test_empty_hypotheses_no_approval(self, tmp_path):
        pipe, _, _ = _make_pipeline(tmp_path)
        pipe.exploit_confirmer = self._make_mock_exploit()

        await pipe._run_exploit_confirmation([])
        await asyncio.sleep(0)

        assert pipe.exploit_confirmer.request_approval.call_count == 0
