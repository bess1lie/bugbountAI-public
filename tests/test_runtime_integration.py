from __future__ import annotations

from pathlib import Path

import pytest

from framework.state_manager.manager import StateManager
from framework.state_manager.models import Role
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import Target, TargetState
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.execution_engine import ExecutionEngine
from framework.pipeline import PipelineOrchestrator
from framework.recovery.manager import RecoveryManager
from framework.scheduler.scheduler import ParallelScheduler


class TestRuntimeIntegration:
    @pytest.fixture(autouse=True)
    def _setup(self, tmp_path: Path):
        self.test_dir = tmp_path / "runtime_integration"
        self.test_dir.mkdir(parents=True)

        self.state_manager = StateManager(state_dir=str(self.test_dir))
        self.target_manager = TargetManager(self.state_manager)
        self.decision_engine = DecisionEngine(self.state_manager, self.target_manager)
        self.execution_engine = ExecutionEngine()
        self.planner = Planner(self.state_manager, self.execution_engine, self.target_manager)
        self.recovery_manager = RecoveryManager(base_dir=str(self.test_dir), state_dir="state_manager")
        self.scheduler = ParallelScheduler()

        self.pipeline = PipelineOrchestrator(
            state_manager=self.state_manager,
            target_manager=self.target_manager,
            decision_engine=self.decision_engine,
            planner=self.planner,
            execution_engine=self.execution_engine,
            recovery_manager=self.recovery_manager,
        )

    @pytest.mark.asyncio
    async def test_full_target_lifecycle(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com",
            priority=10.0,
        )
        self.target_manager.add_target(target)

        self.state_manager.write(
            "task_queue.json",
            {"queue": {"structure": [{"identity": {"task_id": "t1"}, "status": {"current": "CANDIDATE", "entered_at": "2024-01-01T00:00:00"}}]}},
            Role.PLANNER,
            reason="Test setup",
        )

        await self.pipeline.run_cycle()

        retrieved = self.target_manager.get_target("t1")
        assert retrieved is not None

        self.target_manager.complete_target("t1", reason="Tests passed")

        retrieved = self.target_manager.get_target("t1")
        assert retrieved.status == TargetState.COMPLETED

    def test_recovery_of_scanning_target(self):
        target = Target(
            target_id="t1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com",
            status=TargetState.SCANNING,
        )
        self.target_manager.add_target(target)

        self.recovery_manager.target_manager = self.target_manager
        self.recovery_manager.boot()

        retrieved = self.target_manager.get_target("t1")
        assert retrieved.status == TargetState.SCANNING
