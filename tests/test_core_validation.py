import unittest
import shutil
import asyncio
from pathlib import Path


from framework.state_manager.manager import StateManager
from framework.target_manager.manager import TargetManager, Target, TargetState
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.pipeline import PipelineOrchestrator
from framework.execution_engine import ExecutionEngine
from framework.recovery.manager import RecoveryManager, RecoveryStatus
from framework.reporter.reporter import Reporter

class MockAdapter:
    def __init__(self, name="mock_adapter", capability_id="sqli", success=True, result_data=None):
        self.tool_name = name
        self.capability_id = capability_id
        self.success = success
        self.result_data = result_data or [{"vulnerability_type": "SQLi", "severity": "high", "confidence": 0.9, "evidence": "SQLi found"}]

    def run(self, target, timeout=30, **params):
        from framework.core.adapter_base import AdapterResult
        return AdapterResult(
            success=self.success,
            data=self.result_data,
            error=None if self.success else "Mock adapter failure",
            duration_seconds=0.1,
            artifact_path=None
        )

class TestCoreValidation(unittest.TestCase):
    def setUp(self):
        self.test_dir = Path("/tmp/core_validation_test_v5")
        if self.test_dir.exists():
            shutil.rmtree(self.test_dir)
        self.test_dir.mkdir(parents=True)
        
        for d in ["governance", "state_manager", "planner", "recovery", "logs"]:
            (self.test_dir / d).mkdir(parents=True, exist_ok=True)
        
        (self.test_dir / "governance" / "scope.json").write_text('{"validity": {"status": "VALID"}}')
        (self.test_dir / "governance" / "action_policy.json").write_text('{"default": "deny"}')
        
        for f in ["current_state.json", "research_state.json", "hypothesis_state.json", "task_queue.json"]:
            (self.test_dir / "state_manager" / f).write_text('{"revision": 0, "schema_version": "1-0"}')

        self.sm = StateManager(state_dir=str(self.test_dir / "state_manager"))
        self.tm = TargetManager(self.sm)
        self.ee = ExecutionEngine(journal_dir=str(self.test_dir / "execution_journal"))
        self.de = DecisionEngine(state_manager=self.sm, target_manager=self.tm)
        self.pl = Planner(
            state_manager=self.sm,
            execution_engine=self.ee,
            target_manager=self.tm,
            planner_state_path=str(self.test_dir / "planner" / "planner_state.json"),
        )
        
        self.mock_adapter = MockAdapter()
        self.ee.register(self.mock_adapter)
        
        self.pipe = PipelineOrchestrator(
            state_manager=self.sm,
            target_manager=self.tm,
            decision_engine=self.de,
            planner=self.pl,
            execution_engine=self.ee,
            recovery_manager=RecoveryManager(base_dir=str(self.test_dir), target_manager=self.tm),
        )
        
        self.reporter = Reporter(target_manager=self.tm)

    def test_e2e_lifecycle(self):
        t = Target(target_id="t1", domain="example.com", base_url="https://example.com", program="p", scope="s")
        self.tm.add_target(t)
        self.assertEqual(self.tm.get_target("t1").status, TargetState.NEW)
        
        asyncio.run(self.pipe.run_cycle())
        # A full cycle runs recon + vulnerability tests, so the target is
        # completed by the pipeline itself (see docs/state-machine.md).
        self.assertEqual(self.tm.get_target("t1").status, TargetState.COMPLETED)

        self.tm.complete_target("t1", reason="Success")
        self.assertEqual(self.tm.get_target("t1").status, TargetState.COMPLETED)


    def test_failure_path(self):
        t = Target(target_id="tfail", domain="fail.com", base_url="https://fail.com", program="p", scope="s")
        self.tm.add_target(t)
        self.tm.handle_failure(t, "Err 1")
        self.assertEqual(self.tm.get_target("tfail").status, TargetState.QUEUED)
        self.tm.handle_failure(t, "Err 2")
        self.tm.handle_failure(t, "Err 3")
        self.assertEqual(self.tm.get_target("tfail").status, TargetState.FAILED)

    def test_recovery(self):
        self.tm.add_target(Target(target_id="t_rec", domain="rec.com", base_url="https://rec.com", program="p", scope="s"))
        self.tm.mark_scanning("t_rec")
        
        rec_mgr = RecoveryManager(base_dir=str(self.test_dir), target_manager=self.tm)
        result = rec_mgr.boot()
        self.assertEqual(result.status, RecoveryStatus.SUCCESS)
        self.assertIsNotNone(self.tm.get_target("t_rec"))

if __name__ == "__main__":
    unittest.main()
