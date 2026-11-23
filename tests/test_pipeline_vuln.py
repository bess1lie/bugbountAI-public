from __future__ import annotations
 
import pytest
from framework.pipeline import PipelineOrchestrator



class TestPipelineVulnIntegration:
    def test_pipeline_has_vuln_test_method(self):
        assert hasattr(PipelineOrchestrator, "_run_vuln_tests")

    @pytest.mark.asyncio
    async def test_run_vuln_tests_no_urls(self):
        from framework.state_manager.manager import StateManager
        from framework.decision_engine.engine import DecisionEngine
        from framework.planner.planner import Planner
        from framework.execution_engine import ExecutionEngine
        from framework.target_manager.manager import TargetManager
    
        sm = StateManager()
        tm = TargetManager(sm)
        de = DecisionEngine(sm, target_manager=tm)
        ee = ExecutionEngine()
        pl = Planner(sm, ee, target_manager=tm)
        pipe = PipelineOrchestrator(sm, tm, de, pl, ee, domain="test.example.com")
        results = await pipe._run_vuln_tests()
        assert results == []


    def test_hypothesis_generator_in_pipeline(self):
        pipe = PipelineOrchestrator.__init__
        import inspect
        sig = inspect.signature(pipe)
        assert "hypothesis_generator" in sig.parameters

    def test_feed_vuln_results_on_pipeline(self):
        from framework.state_manager.manager import StateManager
        from framework.decision_engine.engine import DecisionEngine
        from framework.planner.planner import Planner
        from framework.execution_engine import ExecutionEngine
        from framework.target_manager.manager import TargetManager

        sm = StateManager()
        tm = TargetManager(sm)
        de = DecisionEngine(sm, target_manager=tm)
        ee = ExecutionEngine()
        pl = Planner(sm, ee, target_manager=tm)
        pipe = PipelineOrchestrator(sm, tm, de, pl, ee, domain="test.example.com")
        assert hasattr(pipe.hg, "feed_vuln_results")
