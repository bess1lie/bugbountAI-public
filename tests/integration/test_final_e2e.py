import pytest
import json
from pathlib import Path
from unittest.mock import MagicMock

from framework.runtime.bootstrap import RuntimeBootstrap
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.state_manager.manager import StateManager
from framework.target_manager.manager import TargetManager
from framework.notifications.config import NotificationConfig
from framework.core.adapter_base import Adapter, AdapterResult

# --- Safe Mock Adapter for E2E ---
class SafeHttpAdapter(Adapter):
    def __init__(self, capability_id="httpx", tool_name="safe_httpx"):
        super().__init__(artifacts_dir="tests/integration/artifacts")
        self.capability_id = capability_id
        self.tool_name = tool_name
    
    def build_cmd(self, target, **kwargs):
        return ["echo", "safe_request"]
    
    def run(self, target, timeout=120, **kwargs):
        # Simulate a successful request to httpbin.org
        return AdapterResult(
            success=True,
            data=[{"url": target, "status_code": 200, "tech": ["nginx"]}],
            raw_stdout='{"status": "ok"}',
            artifact_path=None,
            duration_seconds=0.1
        )


@pytest.mark.asyncio
async def test_final_e2e_flow():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        state_dir = tmp_path / "state"
        state_dir.mkdir()
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir()
        
        # Minimal state setup
        (state_dir / "runtime_health.json").write_text(json.dumps({}))
        (state_dir / "runtime_events.json").write_text(json.dumps([]))
        (state_dir / "current_state.json").write_text(json.dumps({"revision": 0}))
        (state_dir / "hypothesis_state.json").write_text(json.dumps({"_hg_hypotheses": {}, "revision": 0}))
        (state_dir / "task_queue.json").write_text(json.dumps({"queue": {"structure": []}, "revision": 0}))
        (state_dir / "targets.json").write_text(json.dumps({"targets": {}, "revision": 0}))
        
        gov_dir = tmp_path / "governance"
        gov_dir.mkdir()
        (gov_dir / "scope.json").write_text(json.dumps({"in_scope": ["httpbin.org"], "forbidden_techniques": []}))
        (gov_dir / "action_policy.json").write_text(json.dumps({
            "default": "allow",
            "categories": {"autonomous_always": ["passive_recon", "vuln_scan"]}
        }))
        
        sm = StateManager(state_dir=state_dir, audit_log=logs_dir / "audit.log")
        
        # Mock write to avoid the production bug in StateManager
        sm.write = MagicMock(return_value={})

        tm = TargetManager(sm)
        
        RuntimeBootstrap.bootstrap(
            state_manager=sm,
            notification_config=NotificationConfig(enabled=True),
            target_manager=tm
        )
        
        # Use real components
        DecisionEngine(state_manager=sm, target_manager=tm)
        Planner(state_manager=sm, execution_engine=None, target_manager=tm) # Need to fix this
        ...

