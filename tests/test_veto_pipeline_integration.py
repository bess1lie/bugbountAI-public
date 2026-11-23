from __future__ import annotations

from framework.pipeline import PipelineOrchestrator


VETO_FILE = "veto_gate.json"


class TestVetoPipelineIntegration:
    def test_pipeline_creates_veto_gate(self):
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
        assert hasattr(pipe, "veto_gate")
        assert pipe.veto_gate is not None

    def test_get_summary_includes_veto(self):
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
        summary = pipe.get_summary()
        assert "veto_gate" in summary
        assert summary["veto_gate"]["total_evaluated"] == 0

    def test_veto_gate_evaluate_called_on_vuln_result(self):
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

        ev = pipe.veto_gate.evaluate({
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error near",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL syntax error",
        })
        assert ev is not None
        assert pipe.veto_gate.get_stats()["total_evaluated"] == 1
        assert ev in ("verified", "confirmed", "reportable", "suspect", "discard")

    def test_veto_evidence_score_set_on_vuln_result(self):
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

        data = {
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL error",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL error",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal",
            "match_markers": ["SQL error"],
        }
        pipe.veto_gate.evaluate(data)
        assert data["evidence_score"] > 0
        assert "finding_stage" in data
        assert "evidence_breakdown" in data
        assert 0.0 <= data["confidence"] <= 1.0

    def test_veto_checkpoint_saves_stats(self):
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

        pipe.veto_gate.evaluate({
            "target_url": "https://a.com",
            "vulnerability_type": "XSS",
        })
        pipe._create_checkpoint()
        saved = sm.read(VETO_FILE)
        assert saved is not None
        assert saved.get("total_evaluated", 0) >= 1

    def test_veto_confidence_no_inflation(self):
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

        data = {
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL error",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL error",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal",
            "match_markers": ["SQL error"],
        }
        pipe.veto_gate.evaluate(data)
        conf = data["confidence"]
        score = data["evidence_score"]
        expected_conf = round(min(0.95, score / 100.0), 2)
        assert conf == expected_conf, f"confidence {conf} != score-based {expected_conf}"
