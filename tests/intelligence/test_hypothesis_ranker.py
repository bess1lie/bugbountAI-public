
import asyncio
from unittest.mock import AsyncMock, MagicMock
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse
from framework.intelligence.hypothesis_ranker import HypothesisRanker
from framework.intelligence.models import TechnologyAssessment, Evidence
from framework.hypothesis import Hypothesis

def test_ranker_single_hypothesis():
    ranker = HypothesisRanker()
    hyp = Hypothesis(vulnerability_type="SQLi", target="example.com", confidence=0.8, evidence=["error"])
    techs = [TechnologyAssessment(detected_technology="mysql", confidence=1.0)]
    evs = [Evidence(source="scan", content="error", confidence=0.9)]
    
    async def run():
        results = await ranker.rank([hyp], techs, evs)
        assert len(results) == 1
        assert results[0].hypothesis_id == "example.com:SQLi"
        assert results[0].final_score > 0

    asyncio.run(run())

def test_ranker_duplicate_merge():
    ranker = HypothesisRanker()
    hyp1 = Hypothesis(vulnerability_type="SQLi", target="example.com", confidence=0.5, evidence=["ev1"])
    hyp2 = Hypothesis(vulnerability_type="SQLi", target="example.com", confidence=0.8, evidence=["ev2"])
    
    async def run():
        results = await ranker.rank([hyp1, hyp2], [], [])
        assert len(results) == 1
        assert "ev1" in results[0].explanation or results[0].evidence_count == 2
        # Confidence should be max(0.5, 0.8)
        # But we should check if the merge worked
        # Looking at implementation: merged[key].confidence = max(...)
        # The result's confidence is based on the Hypothesis object.
        
    asyncio.run(run())

def test_ranker_conflicting_evidence():
    # Conflict is handled by taking all evidence and letting the score play out
    ranker = HypothesisRanker()
    hyp = Hypothesis(vulnerability_type="XSS", target="example.com", confidence=0.5, evidence=["ev1"])
    techs = []
    evs = [
        Evidence(source="scan1", content="ev1", confidence=1.0),
        Evidence(source="scan2", content="ev1", confidence=0.1),
    ]
    
    async def run():
        results = await ranker.rank([hyp], techs, evs)
        # Evidence confidence is averaged: (1.0 + 0.1) / 2 = 0.55
        # We can check the score is stable
        assert len(results) == 1

    asyncio.run(run())

def test_ranker_deterministic_ordering():
    ranker = HypothesisRanker()
    hyp_low = Hypothesis(vulnerability_type="Low", target="example.com", confidence=0.1, evidence=[])
    hyp_high = Hypothesis(vulnerability_type="High", target="example.com", confidence=0.9, evidence=["critical_ev"])
    
    techs = [TechnologyAssessment(detected_technology="critical_tech", confidence=1.0)]
    evs = [Evidence(source="scan", content="critical_ev", confidence=1.0)]
    
    async def run():
        results = await ranker.rank([hyp_low, hyp_high], techs, evs)
        assert results[0].hypothesis_id.split(":")[-1] == "High"
        assert results[1].hypothesis_id.split(":")[-1] == "Low"

    asyncio.run(run())

def test_ranker_empty_input():
    ranker = HypothesisRanker()
    async def run():
        results = await ranker.rank([], [], [])
        assert results == []
    asyncio.run(run())

def test_ranker_ai_advisory():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    
    # Mock AI to suggest a specific confidence
    mock_prov = MagicMock()
    mock_prov.provider_id = "p1"
    async def mock_gen(request):
        return AIResponse(
            content='{"suggested_confidence": 0.99, "reasoning": "AI is sure", "score_delta": 0.1, "business_risk": "LOW", "ai_confidence": 0.9}',
            model_id="m1",
            provider_id="p1"
        )


    mock_prov.generate = mock_gen
    ai_manager.registry.register(mock_prov)
    async def mock_route(req, call): return await call(mock_prov, req)
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    ranker = HypothesisRanker(ai_manager=ai_manager)
    hyp = Hypothesis(vulnerability_type="SQLi", target="example.com", confidence=0.5, evidence=[])
    
    async def run():
        results = await ranker.rank([hyp], [], [])
        assert results[0].ai_confidence == 0.9
        assert "AI is sure" in results[0].explanation

    asyncio.run(run())
