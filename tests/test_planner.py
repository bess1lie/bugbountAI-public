from __future__ import annotations

import json
from pathlib import Path

import pytest

from framework.planner.models import (
    ExecutionPlan, Subtask, SubtaskStatus, PlanStatus,
    RiskLevel, RiskComponent,
)
from framework.planner.dag import DAGBuilder, CycleError, DependencyError
from framework.planner.budget import BudgetEstimator
from framework.planner.planner import Planner
from framework.state_manager.manager import StateManager, Role
from framework.state_manager.models import utcnow
from framework.execution_engine import ExecutionEngine
from framework.target_manager.manager import TargetManager


def _init_state(tmp_path: Path, overrides: dict | None = None) -> Path:
    base = tmp_path / "state_manager"
    base.mkdir(parents=True, exist_ok=True)

    defaults = {
        "current_state.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "current_program": {}, "current_target": {"asset_id": "test.example.com"},
            "workflow_stage": {"program_fsm": "HUNTING"},
            "active_surface": {}, "current_task": {"task_id": None},
            "current_hypothesis": {}, "planner_status": {}, "selected_action": {},
            "pending_action": {}, "fatigue": {"counter": 0, "threshold": 5},
            "session_context": {"session_id": "test-session"},
            "alerts": {},
        },
        "research_state.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "assets": {"structure": {}}, "surface_inventory": {"structure": {}},
            "attack_graph": {}, "technologies": {}, "workflow_progress": {},
            "checklist": {}, "coverage": {}, "session_history_refs": {},
        },
        "hypothesis_state.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "_hg_hypotheses": {}, "_hg_stats": {},
        },
        "task_queue.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "queue": {"structure": [], "description": "test"},
            "status_enum": {}, "ordering": {}, "limits": {},
        },
    }
    data = {**defaults, **(overrides or {})}
    for name, content in data.items():
        (base / name).write_text(json.dumps(content, indent=2))
    return base


def _make_planner(tmp_path: Path) -> tuple[Planner, StateManager, ExecutionEngine]:
    state_dir = _init_state(tmp_path)
    audit_log = tmp_path / "logs" / "audit_log"
    audit_log.parent.mkdir(parents=True, exist_ok=True)
    sm = StateManager(state_dir=state_dir, audit_log=str(audit_log))
    ee = ExecutionEngine(journal_dir=str(tmp_path / "journal"))
    tm = TargetManager(sm)
    planner = Planner(
        state_manager=sm,
        execution_engine=ee,
        target_manager=tm,
        planner_state_path=str(tmp_path / "planner_state.json"),
    )
    return planner, sm, ee


class TestRiskLevel:
    def test_default_risk(self):
        rl = RiskLevel()
        assert rl.composite == RiskComponent.LOW

    def test_compute_max(self):
        rl = RiskLevel(
            scope_risk=RiskComponent.LOW,
            governance_risk=RiskComponent.HIGH,
            third_party_risk=RiskComponent.MODERATE,
        )
        assert rl.compute() == RiskComponent.HIGH

    def test_forbidden_risk(self):
        rl = RiskLevel(third_party_risk=RiskComponent.FORBIDDEN)
        assert rl.compute() == RiskComponent.FORBIDDEN

    def test_to_dict(self):
        rl = RiskLevel(scope_risk=RiskComponent.MODERATE)
        rl.compute()
        d = rl.to_dict()
        assert d["scope_risk"] == "moderate"
        assert d["composite"] == "moderate"


class TestSubtask:
    def test_default_status(self):
        st = Subtask(subtask_id="s1", sequence_index=0, capability_id="httpx")
        assert st.status == SubtaskStatus.PLANNED

    def test_to_dict_roundtrip(self):
        st = Subtask(
            subtask_id="s1", sequence_index=0, capability_id="httpx",
            expected_outputs=["urls"], completion_criteria=["http 200"],
        )
        d = st.to_dict()
        assert d["subtask_id"] == "s1"
        assert d["capability_id"] == "httpx"
        assert d["expected_outputs"] == ["urls"]


class TestExecutionPlan:
    def test_default_status(self):
        plan = ExecutionPlan(plan_id="p1", objective="test", parent_task_id="t1")
        assert plan.status == PlanStatus.BUILDING

    def test_to_dict_roundtrip(self):
        plan = ExecutionPlan(
            plan_id="p1", objective="Test plan", parent_task_id="t1",
            subtasks=[Subtask(subtask_id="s1", sequence_index=0, capability_id="httpx")],
        )
        d = plan.to_dict()
        assert d["plan_id"] == "p1"
        assert len(d["subtasks"]) == 1
        assert d["subtasks"][0]["capability_id"] == "httpx"

    def test_from_dict(self):
        data = {
            "plan_id": "p1", "objective": "Test", "parent_task_id": "t1",
            "subtasks": [{"subtask_id": "s1", "sequence_index": 0, "capability_id": "httpx"}],
        }
        plan = ExecutionPlan.from_dict(data)
        assert plan.plan_id == "p1"
        assert len(plan.subtasks) == 1
        assert plan.subtasks[0].capability_id == "httpx"


class TestDAGBuilder:
    def test_empty_dag(self):
        dag = DAGBuilder()
        assert dag.topological_sort() == []

    def test_single_node(self):
        dag = DAGBuilder()
        st = Subtask(subtask_id="s1", sequence_index=0, capability_id="httpx")
        dag.add_subtask(st)
        result = dag.topological_sort()
        assert len(result) == 1
        assert result[0].subtask_id == "s1"

    def test_linear_dag(self):
        dag = DAGBuilder()
        s1 = Subtask(subtask_id="s1", sequence_index=0, capability_id="a")
        s2 = Subtask(subtask_id="s2", sequence_index=1, capability_id="b")
        s3 = Subtask(subtask_id="s3", sequence_index=2, capability_id="c")
        dag.add_subtask(s1)
        dag.add_subtask(s2)
        dag.add_subtask(s3)
        dag.add_dependency("s1", "s2")
        dag.add_dependency("s2", "s3")
        order = dag.topological_sort()
        ids = [s.subtask_id for s in order]
        assert ids.index("s1") < ids.index("s2")
        assert ids.index("s2") < ids.index("s3")

    def test_cycle_detection(self):
        dag = DAGBuilder()
        s1 = Subtask(subtask_id="s1", sequence_index=0, capability_id="a")
        s2 = Subtask(subtask_id="s2", sequence_index=1, capability_id="b")
        dag.add_subtask(s1)
        dag.add_subtask(s2)
        dag.add_dependency("s1", "s2")
        dag.add_dependency("s2", "s1")
        with pytest.raises(CycleError):
            dag.topological_sort()

    def test_missing_dependency(self):
        dag = DAGBuilder()
        s1 = Subtask(subtask_id="s1", sequence_index=0, capability_id="a")
        dag.add_subtask(s1)
        with pytest.raises(DependencyError):
            dag.add_dependency("s1", "nonexistent")

    def test_detect_cycle_returns_empty_on_cycle(self):
        dag = DAGBuilder()
        s1 = Subtask(subtask_id="s1", sequence_index=0, capability_id="a")
        s2 = Subtask(subtask_id="s2", sequence_index=1, capability_id="b")
        dag.add_subtask(s1)
        dag.add_subtask(s2)
        dag.add_dependency("s1", "s2")
        dag.add_dependency("s2", "s1")
        assert dag.detect_cycle() == []

    def test_detect_cycle_returns_order(self):
        dag = DAGBuilder()
        s1 = Subtask(subtask_id="s1", sequence_index=0, capability_id="a")
        s2 = Subtask(subtask_id="s2", sequence_index=1, capability_id="b")
        dag.add_subtask(s1)
        dag.add_subtask(s2)
        dag.add_dependency("s1", "s2")
        order = dag.detect_cycle()
        assert len(order) == 2
        assert order[0] == "s1"
        assert order[1] == "s2"

    def test_dependency_chain_length(self):
        dag = DAGBuilder()
        s1 = Subtask(subtask_id="s1", sequence_index=0, capability_id="a")
        s2 = Subtask(subtask_id="s2", sequence_index=1, capability_id="b")
        s3 = Subtask(subtask_id="s3", sequence_index=2, capability_id="c")
        dag.add_subtask(s1)
        dag.add_subtask(s2)
        dag.add_subtask(s3)
        dag.add_dependency("s1", "s2")
        dag.add_dependency("s2", "s3")
        assert dag.get_dependency_chain_length("s3") == 2
        assert dag.get_dependency_chain_length("s1") == 0

    def test_make_params_hash(self):
        h1 = DAGBuilder.make_params_hash("httpx", "example.com", {"timeout": 10})
        h2 = DAGBuilder.make_params_hash("httpx", "example.com", {"timeout": 10})
        h3 = DAGBuilder.make_params_hash("httpx", "example.com", {"timeout": 20})
        assert h1 == h2
        assert h1 != h3

    def test_build_for_recon_structure(self):
        subtasks = DAGBuilder.build_for_recon("example.com", "example.com", "asset1")
        assert len(subtasks) == 5
        assert subtasks[0].capability_id == "subdomain_enumeration"
        assert subtasks[1].capability_id == "dns_resolution"
        assert subtasks[2].capability_id == "http_probing"
        assert subtasks[3].capability_id == "content_discovery"
        assert subtasks[4].capability_id == "fuzzing"

    def test_build_for_recon_sequential_indices(self):
        subtasks = DAGBuilder.build_for_recon("t", "d", "a")
        for i, st in enumerate(subtasks):
            assert st.sequence_index == i

    def test_build_for_gql_structure(self):
        subtasks = DAGBuilder.build_for_gql("example.com/graphql", "example.com", "asset1")
        assert len(subtasks) == 3
        assert subtasks[0].capability_id == "graphql_discovery"
        assert subtasks[1].capability_id == "graphql_introspection"
        assert subtasks[2].capability_id == "graphql_risk_analysis"

    def test_build_for_hypothesis_structure(self):
        subtasks = DAGBuilder.build_for_hypothesis("hyp123", "asset1", "example.com")
        assert len(subtasks) == 2
        assert subtasks[0].capability_id == "http_probing"
        assert subtasks[1].capability_id == "fuzzing"


class TestBudgetEstimator:
    def test_estimate_known_capability(self):
        est = BudgetEstimator.estimate("subfinder")
        assert est["cost"] == "low"
        assert est["time"] == "medium"

    def test_estimate_unknown_capability(self):
        est = BudgetEstimator.estimate("unknown_tool")
        assert est["cost"] == "medium"

    def test_estimate_plan_empty(self):
        est = BudgetEstimator.estimate_plan([])
        assert est["estimated_cost"] == "none"

    def test_estimate_plan_takes_max(self):
        from framework.planner.models import Subtask
        subtasks = [
            Subtask(subtask_id="s1", sequence_index=0, capability_id="subfinder"),
            Subtask(subtask_id="s2", sequence_index=1, capability_id="katana"),
        ]
        est = BudgetEstimator.estimate_plan(subtasks)
        assert est["estimated_cost"] == "medium"
        assert est["estimated_tokens"] == "high"
        assert est["estimated_time"] == "high"

    def test_information_gain_high(self):
        assert BudgetEstimator.estimate_information_gain("hypothesis", 0.8) == "high"
        assert BudgetEstimator.estimate_information_gain("approval_resume", 0.5) == "high"

    def test_information_gain_incremental(self):
        assert BudgetEstimator.estimate_information_gain("surface_gap", 0.5) == "incremental"
        assert BudgetEstimator.estimate_information_gain("surface_analysis", 0.3) == "incremental"

    def test_information_gain_low(self):
        assert BudgetEstimator.estimate_information_gain("fallback", 0.1) == "low"
        assert BudgetEstimator.estimate_information_gain("unknown", 0.0) == "low"


class TestPlannerUnit:
    @pytest.mark.asyncio
    async def test_cycle_returns_idle_when_no_task(self, tmp_path):
        planner, sm, ee = _make_planner(tmp_path)
        result = await planner.cycle()
        assert result["status"] == "wait_for_task"
        assert result["waiting"] is True

    @pytest.mark.asyncio
    async def test_cycle_returns_standby_on_sticky_alert(self, tmp_path):
        planner, sm, ee = _make_planner(tmp_path)
        current = sm.read("current_state.json")
        current["alerts"]["scope_lost"] = True
        current["workflow_stage"]["program_fsm"] = "SCOPE_LOST"
        sm.write("current_state.json", current, Role.RECOVERY,
                 reason="test: set scope_lost")
        result = await planner.cycle()
        assert result["status"] == "standby"
        assert result["waiting"] is True

    @pytest.mark.asyncio
    async def test_build_plan_creates_execution_plan(self, tmp_path):
        planner, sm, ee = _make_planner(tmp_path)

        current = sm.read("current_state.json")
        current["current_task"] = {"task_id": "test_task_1", "source_pool": "surface_gap"}
        sm.write("current_state.json", current, Role.PLANNER, reason="test: set task")

        tq = sm.read("task_queue.json")
        tq["queue"]["structure"] = [{
            "identity": {"task_id": "test_task_1", "created_at": utcnow(), "created_by_role": "Planner"},
            "priority": {"composite_priority": 0.6, "priority_computed_at": utcnow()},
            "source": {"source_pool": "surface_gap"},
            "links": {"asset_id": "test.example.com"},
            "signature": "abc123",
            "status": {"current": "CANDIDATE", "entered_at": utcnow()},
        }]
        sm.write("task_queue.json", tq, Role.PLANNER, reason="test: add task")

        result = await planner.cycle()
        assert result["status"] in ("completed", "partial", "failed")

    def test_replan_exhaustion(self, tmp_path):
        planner, sm, ee = _make_planner(tmp_path)

        current = sm.read("current_state.json")
        current["current_task"] = {"task_id": "task_replan", "source_pool": "surface_gap"}
        sm.write("current_state.json", current, Role.PLANNER, reason="test: set task")

        tq = sm.read("task_queue.json")
        tq["queue"]["structure"] = [{
            "identity": {"task_id": "task_replan", "created_at": utcnow(), "created_by_role": "Planner"},
            "priority": {"composite_priority": 0.5, "priority_computed_at": utcnow()},
            "source": {"source_pool": "surface_gap"},
            "links": {"asset_id": "test.example.com"},
            "signature": "abc123",
            "status": {"current": "CANDIDATE", "entered_at": utcnow()},
        }]
        sm.write("task_queue.json", tq, Role.PLANNER, reason="test: add task")

        from framework.planner.models import ExecutionPlan, PlanStatus
        planner._current_plan = ExecutionPlan(
            plan_id="replan_test_plan",
            objective="test",
            parent_task_id="task_replan",
            status=PlanStatus.IN_PROGRESS,
        )

        planner._replan_count["task_replan"] = 3
        planner.supersede_current_plan("test exhaustion", "execution_failed")

        tq = sm.read("task_queue.json")
        task = tq["queue"]["structure"][0]
        assert task["status"]["current"] == "CANCELLED"

    def test_metrics_tracking(self, tmp_path):
        planner, sm, ee = _make_planner(tmp_path)
        metrics = planner.get_metrics()
        assert metrics["plans_built"] == 0
        assert metrics["replans"] == 0


class TestPlannerExecution:
    @pytest.mark.asyncio
    async def test_execute_plan_with_mock_adapters(self, tmp_path):
        from framework.core.adapter_base import Adapter, AdapterResult

        class MockAdapter(Adapter):
            capability_id = "httpx"
            tool_name = "httpx"
            description = "Mock HTTPX"
            def build_cmd(self, target, **kwargs):
                return ["echo", "mock"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=True, data=[{"url": target}])

        class MockFFUF(Adapter):
            capability_id = "ffuf"
            tool_name = "ffuf"
            description = "Mock FFUF"
            def build_cmd(self, target, **kwargs):
                return ["echo", "mock"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=True, data=[{"dir": "/admin"}])

        planner, sm, ee = _make_planner(tmp_path)
        ee.register(MockAdapter())
        ee.register(MockFFUF())

        from framework.planner.models import Subtask, ExecutionPlan
        plan = ExecutionPlan(
            plan_id="test_exec_1",
            objective="Test execution",
            parent_task_id="task_exec_1",
            subtasks=[
                Subtask(subtask_id="st1", sequence_index=0, capability_id="httpx",
                        target_signature="example.com"),
                Subtask(subtask_id="st2", sequence_index=1, capability_id="ffuf",
                        target_signature="example.com"),
            ],
            status=PlanStatus.READY,
        )

        planner._current_plan = plan
        outcomes = await planner._execute_plan(plan)
        assert len(outcomes) == 2
        assert outcomes[0]["status"] == "COMPLETED"
        assert outcomes[1]["status"] == "COMPLETED"

    @pytest.mark.asyncio
    async def test_execute_plan_with_failure(self, tmp_path):
        from framework.core.adapter_base import Adapter, AdapterResult

        class FailingAdapter(Adapter):
            capability_id = "httpx"
            tool_name = "httpx"
            description = "Failing mock"
            def build_cmd(self, target, **kwargs):
                return ["false"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=False, error="Mock failure")

        planner, sm, ee = _make_planner(tmp_path)
        ee.register(FailingAdapter())

        from framework.planner.models import Subtask, ExecutionPlan, PlanStatus
        plan = ExecutionPlan(
            plan_id="test_fail_1",
            objective="Test failure",
            parent_task_id="task_fail_1",
            subtasks=[
                Subtask(subtask_id="st_fail", sequence_index=0, capability_id="httpx",
                        target_signature="example.com"),
            ],
            status=PlanStatus.READY,
        )

        planner._current_plan = plan
        outcomes = await planner._execute_plan(plan)
        assert len(outcomes) == 1
        assert outcomes[0]["status"] == "FAILED"


class TestPipelineOrchestrator:
    @pytest.mark.asyncio
    async def test_run_cycle_idle(self, tmp_path):
        from framework.decision_engine import DecisionEngine, TaskSelector, PriorityModel, ConfidenceModel, DeterministicStrategy
        from framework.pipeline import PipelineOrchestrator

        state_dir = _init_state(tmp_path)
        audit_log = tmp_path / "logs" / "audit_log"
        audit_log.parent.mkdir(parents=True, exist_ok=True)
        sm = StateManager(state_dir=state_dir, audit_log=str(audit_log))
        ee = ExecutionEngine(journal_dir=str(tmp_path / "journal"))
        tm = TargetManager(sm)

        selector = TaskSelector(
            priority_model=PriorityModel(),
            confidence_model=ConfidenceModel(),
            strategy=DeterministicStrategy(),
        )
        de = DecisionEngine(state_manager=sm, selector=selector, target_manager=tm)

        planner = Planner(
            state_manager=sm,
            execution_engine=ee,
            target_manager=tm,
            planner_state_path=str(tmp_path / "planner_state.json"),
        )

        pipeline = PipelineOrchestrator(
            state_manager=sm,
            target_manager=tm,
            decision_engine=de,
            planner=planner,
            execution_engine=ee,
            domain="test.example.com",
        )

        result = await pipeline.run_cycle()
        assert result["decision"]["is_idle"] is True

    @pytest.mark.asyncio
    async def test_run_full_loop(self, tmp_path):
        from framework.decision_engine import (
            DecisionEngine, TaskSelector, PriorityModel, ConfidenceModel,
            DeterministicStrategy,
        )
        from framework.pipeline import PipelineOrchestrator

        state_dir = _init_state(tmp_path)
        audit_log = tmp_path / "logs" / "audit_log"
        audit_log.parent.mkdir(parents=True, exist_ok=True)
        sm = StateManager(state_dir=state_dir, audit_log=str(audit_log))
        ee = ExecutionEngine(journal_dir=str(tmp_path / "journal"))

        from framework.core.adapter_base import Adapter, AdapterResult

        class MockSubfinder(Adapter):
            capability_id = "subfinder"
            tool_name = "subfinder"
            description = "Mock"
            def build_cmd(self, target, **kwargs):
                return ["echo", "mock"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=True, data=[{"host": f"www.{target}"}])

        class MockDnsx(Adapter):
            capability_id = "dnsx"
            tool_name = "dnsx"
            description = "Mock"
            def build_cmd(self, target, **kwargs):
                return ["echo", "mock"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=True, data=[{"host": target, "a": ["1.2.3.4"]}])

        class MockHttpx(Adapter):
            capability_id = "httpx"
            tool_name = "httpx"
            description = "Mock"
            def build_cmd(self, target, **kwargs):
                return ["echo", "mock"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=True, data=[{"url": f"https://{target}", "host": target}])

        class MockKatana(Adapter):
            capability_id = "katana"
            tool_name = "katana"
            description = "Mock"
            def build_cmd(self, target, **kwargs):
                return ["echo", "mock"]
            def run(self, target, timeout=120, **kwargs):
                return AdapterResult(success=True, data=[{"endpoint": f"https://{target}/admin"}])

        ee.register(MockSubfinder())
        ee.register(MockDnsx())
        ee.register(MockHttpx())
        ee.register(MockKatana())

        tm = TargetManager(sm)

        hs = sm.read("hypothesis_state.json")
        hs["_hg_hypotheses"] = {
            "Test Vuln|test.example.com": {
                "vulnerability_type": "Test Vuln",
                "target": "test.example.com",
                "confidence": 0.9,
                "status": "pending",
                "first_seen": utcnow(),
            },
        }
        sm.write("hypothesis_state.json", hs, Role.ANALYST, reason="test: add hypothesis")

        selector = TaskSelector(
            priority_model=PriorityModel(),
            confidence_model=ConfidenceModel(),
            strategy=DeterministicStrategy(),
        )
        de = DecisionEngine(state_manager=sm, selector=selector, target_manager=tm)

        planner = Planner(
            state_manager=sm,
            execution_engine=ee,
            target_manager=tm,
            planner_state_path=str(tmp_path / "planner_state.json"),
        )

        pipeline = PipelineOrchestrator(
            state_manager=sm,
            target_manager=tm,
            decision_engine=de,
            planner=planner,
            execution_engine=ee,
            domain="test.example.com",
        )

        cycles = await pipeline.run_continuous(max_cycles=3)

        assert len(cycles) > 0
        for cycle in cycles:
            assert "decision" in cycle
            assert "plan" in cycle
