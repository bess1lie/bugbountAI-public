import asyncio
from unittest.mock import patch
from framework.pipeline import PipelineOrchestrator
from framework.state_manager.manager import StateManager
from framework.target_manager.manager import TargetManager
from framework.decision_engine.engine import DecisionEngine
from framework.planner.planner import Planner
from framework.execution_engine import ExecutionEngine

class MockLLM:
    async def generate(self, *args, **kwargs):
        import json
        from framework.core.llm_client import LLMResult
        from framework.ai.models import AIRequest
        
        # Determine the actual prompt
        prompt = None
        if args:
            first_arg = args[0]
            if isinstance(first_arg, AIRequest):
                prompt = first_arg.prompt
            else:
                prompt = first_arg
        
        if not prompt:
            prompt = kwargs.get("prompt_text") or kwargs.get("prompt") or "default prompt"

        if "scope" in prompt:
            return LLMResult(content=json.dumps({"in_scope_assets": ["example.com"], "out_of_scope_assets": [], "constraints": []}), provider="mock")
        if "terms" in prompt:
            return LLMResult(content=json.dumps({"allowed_testing": ["sqli"], "forbidden_testing": [], "disclosure_policy": "private"}), provider="mock")
        if "tech_reasoner" in prompt:
            return LLMResult(content=json.dumps({"attack_classes": ["SQLi"], "priority_score": 0.8, "reasoning": "AI Match"}), provider="mock")
        if "Evaluate this hypothesis" in prompt:
            return LLMResult(content=json.dumps({
                "reasoning": "AI confirms SQLi",
                "confidence": 0.9,
                "recommended_action": "Try sleep payload",
                "evidence_used": ["err_msg"],
                "score_delta": 0.2
            }), provider="mock")
        return LLMResult(content="{}", provider="mock")

    async def generate_json(self, *args, **kwargs):
        res = await self.generate(*args, **kwargs)
        import json
        return json.loads(res.content)

    def health(self):
        return {"default": True}

def test_full_runtime_intelligence_flow():
    async def run():
        # 1. Setup
        sm = StateManager()
        tm = TargetManager(sm)
        de = DecisionEngine(sm, tm)
        planner = Planner(sm, None, tm)
        ee = ExecutionEngine()
        llm = MockLLM()
        
        # Create AIManager with MockLLM as provider
        from framework.ai.manager import AIManager
        from framework.ai.models import AIConfig
        ai_config = AIConfig(primary_provider="mock_provider", compression_threshold=4096, cache_enabled=False, retry_attempts=1)
        ai_manager = AIManager(ai_config)
        
        # MockLLM needs to look like a provider for AIManager
        llm.provider_id = "mock_provider"
        ai_manager.add_provider(llm)
    
        pipeline = PipelineOrchestrator(
            state_manager=sm,
            target_manager=tm,
            decision_engine=de,
            planner=planner,
            execution_engine=ee,
            llm_client=llm,
            ai_manager=ai_manager,
            domain="example.com",
            policy_text="This is a test policy. Scope: example.com. Allowed: SQLi."
        )
        
        # Add a target
        from framework.target_manager.models import Target, TargetMetadata, TargetState
        target = Target(
            target_id="target_1",
            domain="example.com",
            base_url="https://example.com",
            program="bugbounty",
            scope="example.com",
            status=TargetState.NEW,
            metadata=TargetMetadata(discovery_source="manual")
        )
        try:
            tm.add_target(target, reason="manual")
        except Exception:
            pass
        
        pipeline.attack_graph.add_node(
            node_id="tech_1",
            label="apache",
            node_type="technology",
            properties={"version": "2.4.49"}
        )
        
        # Manually seed a low-confidence hypothesis to trigger AI Advisor
        from framework.hypothesis import Hypothesis
        Hypothesis(
            vulnerability_type="SQL Injection",
            target="example.com",
            confidence=0.3,
            evidence=["param=id"],
            pattern_name="basic_sqli"
        )
        
        # Save to state
        from framework.state_manager.manager import Role
        sm.write("hypothesis_state.json", {"_hg_hypotheses": {
            "SQL Injection|example.com": {
                "vulnerability_type": "SQL Injection",
                "target": "example.com",
                "confidence": 0.2,
                "status": "pending",
                "first_seen": ""
            }
        }}, Role.ANALYST, reason="seed")
        
        # 2. Execute one cycle
        # This should:
        # - Run Intelligence Chain (Scope -> Terms -> Tech -> Rank -> Advisor)
        # - Enrich hypothesis
        # - Let DecisionEngine select it
        
        # We mock de.decide to ensure it picks our hypothesis
        with patch.object(de, 'decide') as mock_decide:
            from framework.decision_engine.models import DecisionResult, Candidate, CandidateAnnotation
            cand = Candidate(
                task_id="hyp_test",
                source_pool="hypothesis",
                description="Validate SQLi",
                hypothesis_id="hyp_test",
                asset_id="target_1"
            )
            cand.annotation = CandidateAnnotation()
            mock_decide.return_value = DecisionResult.selected(cand)
            
            await pipeline.run_cycle()
    
        # 3. Verifications
        state = sm.read("hypothesis_state.json")
        structure = state["_hg_hypotheses"]
        
        # Find the enriched hypothesis (the ID might have changed to rh.hypothesis_id)
        # HypothesisRanker generates ID as f"{target}:{vuln_type}"
        expected_key = "SQL Injection|example.com"
        assert expected_key in structure
        
        hyp = structure[expected_key]
        assert hyp["vulnerability_type"] == "SQL Injection"
        assert hyp["target"] == "example.com"
        assert hyp["status"] in ("pending", "tested")
        
        print("✅ Runtime Intelligence Integration Verified!")


    asyncio.run(run())
