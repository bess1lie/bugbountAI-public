import pytest
import asyncio
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from framework.runtime.bootstrap import RuntimeBootstrap
from framework.pipeline import PipelineOrchestrator
from framework.execution_engine import ExecutionEngine
from framework.core.adapter_base import Adapter, AdapterResult
from framework.state_manager.manager import StateManager
from framework.notifications.config import NotificationConfig
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import Target
from framework.health.runtime_health import HealthState
from framework.decision_engine.models import DecisionResult, Candidate
from framework.governance.governance import Governance

import logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- Mocks ---

class MockSafeAdapter(Adapter):
    def __init__(self, capability_id="xss", tool_name="mock_xss"):
        super().__init__(artifacts_dir="tests/integration/artifacts")
        self.capability_id = capability_id
        self.tool_name = tool_name
    
    def build_cmd(self, target, **kwargs):
        return ["echo", "mock_output"]
    
    def run(self, target, timeout=120, **kwargs):
        return AdapterResult(
            success=True,
            data=[{"vulnerability_type": "xss", "confidence": 0.9, "evidence": "reflected parameter"}],
            raw_stdout='{"vulnerability_type": "xss", "confidence": 0.9, "evidence": "reflected parameter"}\n',
            artifact_path="tests/integration/artifacts/mock_artifact.json",
            duration_seconds=0.1
        )

class MockNotificationProvider:
    def __init__(self):
        self.sent_messages = []
    def get_name(self): return "mock_provider"
    async def send(self, message):
        self.sent_messages.append(message)
        return True

# --- Fixtures ---

@pytest.fixture
def runtime_env():
    import tempfile

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_dir = tmp_path / "state"
        state_dir.mkdir()
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir()
        
        (state_dir / "runtime_health.json").write_text(json.dumps({}))
        (state_dir / "runtime_events.json").write_text(json.dumps([]))
        (state_dir / "current_state.json").write_text(json.dumps({"revision": 0}))
        (state_dir / "hypothesis_state.json").write_text(json.dumps({"_hg_hypotheses": {}, "revision": 0}))
        (state_dir / "task_queue.json").write_text(json.dumps({"queue": {"structure": []}, "revision": 0}))
        (state_dir / "targets.json").write_text(json.dumps({"targets": {}, "revision": 0}))
        
        gov_dir = tmp_path / "governance"
        gov_dir.mkdir()
        scope_file = gov_dir / "scope.json"
        scope_file.write_text(json.dumps({"in_scope": ["test.example.com"], "forbidden_techniques": []}))
        
        policy_file = gov_dir / "action_policy.json"
        policy_file.write_text(json.dumps({
            "default": "deny",
            "categories": {
                "autonomous_always": [],
                "requires_human_confirmation": ["passive_recon"],
                "never_even_with_approval": []
            }
        }))
        
        sm = StateManager(state_dir=state_dir, audit_log=logs_dir / "audit.log")
        tm = TargetManager(sm)
        
        # Reset EventBus for each test to use the current state_manager
        from framework.events.bus import EventBus
        EventBus._instance = None
        EventBus.initialize(sm)
        
        ctx = RuntimeBootstrap.bootstrap(
            state_manager=sm,
            notification_config=NotificationConfig(enabled=True),
            target_manager=tm
        )

        
        provider = MockNotificationProvider()
        ctx.notification_manager.add_provider(provider)
        
        # Target Setup
        test_target = Target(
            target_id="test.example.com",
            domain="test.example.com",
            base_url="https://test.example.com",
            program="bugbounty",
            scope="all"
        )
        ctx.target_manager.add_target(test_target)
        
        yield ctx, provider, scope_file, policy_file

# --- Tests ---

@pytest.mark.asyncio
async def test_kill_switch(runtime_env):
    ctx, _, _, _ = runtime_env
    await ctx.kill_switch.trigger(reason="Test Halt")
    assert ctx.kill_switch.is_halted is True

    @pytest.mark.asyncio
    async def test_checkpoint_manager(runtime_env):
        ctx, _, _, _ = runtime_env
        cp = await ctx.checkpoint_manager.create_snapshot(trigger="test")
        assert "checkpoint_id" in cp
        assert await ctx.checkpoint_manager.restore_latest() is not None



@pytest.mark.asyncio
async def test_supervisor(runtime_env):
    ctx, _, _, _ = runtime_env
    ctx.health_monitor.update_state("notification_manager", HealthState.FAILED, "Simulated Crash")
    await ctx.supervisor._check_health()
    assert ctx.kill_switch.is_halted is True

@pytest.mark.asyncio
async def test_approval_system(runtime_env):
    ctx, _, scope_file, policy_file = runtime_env
    
    from framework.decision_engine.engine import DecisionEngine
    from framework.planner.planner import Planner
    
    mock_de = MagicMock(spec=DecisionEngine)
    mock_planner = MagicMock(spec=Planner)
    
    candidate = Candidate(task_id="task_xss_1", source_pool="vuln_scan", description="XSS test", asset_id="test.example.com")
    mock_de.decide.return_value = DecisionResult.selected(candidate)
    mock_planner.cycle.return_value = {"subtask_outcomes": [], "metrics": {}}
    
    ee = ExecutionEngine()
    gov = Governance(
        scope_path=str(scope_file),
        policy_path=str(policy_file),
        pending_path=str(scope_file.parent / "pending_approval.md"),
    )
    
    pipeline = PipelineOrchestrator(
        state_manager=ctx.state_manager,
        target_manager=ctx.target_manager,
        decision_engine=mock_de,
        planner=mock_planner,
        execution_engine=ee,
        governance=gov,
        notification_manager=ctx.notification_manager,
        domain="test.example.com"
    )
    
    result = await pipeline.run_cycle()
    assert result["governance"]["requires_human"] is True


@pytest.mark.asyncio
async def test_dashboard_api(runtime_env):
    ctx, _, _, _ = runtime_env
    # Simulate a pipeline run
    ctx.pipeline = MagicMock()
    ctx.pipeline.get_summary.return_value = {"cycle_count": 5, "status": "active"}
    ctx.dashboard_api.pipeline = ctx.pipeline
    
    summary = ctx.dashboard_api.get_pipeline_summary()
    assert summary["cycle_count"] == 5



@pytest.mark.asyncio
async def test_notification_runtime(runtime_env):
    ctx, provider, scope_file, policy_file = runtime_env
    
    from framework.decision_engine.engine import DecisionEngine
    from framework.planner.planner import Planner
    
    mock_de = MagicMock(spec=DecisionEngine)
    mock_planner = MagicMock(spec=Planner)
    
    candidate = Candidate(task_id="task_xss_1", source_pool="vuln_scan", description="XSS test", asset_id="test.example.com")
    mock_de.decide.return_value = DecisionResult.selected(candidate)
    mock_planner.cycle.return_value = {
        "subtask_outcomes": [{"capability_id": "httpx", "target": "test.example.com", "status": "COMPLETED", "status_code": 200, "tech": ["php"]}],
        "metrics": {}
    }
    
    ee = ExecutionEngine()
    ee.register(MockSafeAdapter(capability_id="xss"))
    gov = Governance(
        scope_path=str(scope_file),
        policy_path=str(policy_file),
        pending_path=str(scope_file.parent / "pending_approval.md"),
    )
    
    pipeline = PipelineOrchestrator(
        state_manager=ctx.state_manager,
        target_manager=ctx.target_manager,
        decision_engine=mock_de,
        planner=mock_planner,
        execution_engine=ee,
        governance=gov,
        notification_manager=ctx.notification_manager,
        domain="test.example.com"
    )
    
    with patch.object(gov.approval_tracker, 'is_approved', return_value=True):
        ctx.notification_manager.start()
        await pipeline.run_cycle()
        await asyncio.sleep(0.2)
        ctx.notification_manager.stop()

    
    assert len(provider.sent_messages) > 0
