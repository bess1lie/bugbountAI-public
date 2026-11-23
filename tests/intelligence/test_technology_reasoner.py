
import asyncio
from unittest.mock import AsyncMock, MagicMock
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse
from framework.intelligence.technology_reasoner import TechnologyReasoner

def test_reasoner_deterministic_match():
    # No AI needed for deterministic match
    reasoner = TechnologyReasoner()
    
    fingerprints = [
        {"name": "Apache", "version": "2.4.49"},
        {"name": "Redis", "version": None},
    ]
    
    # Since assess is async because of the AI fallback, we wrap it
    async def run():
        results = await reasoner.assess(fingerprints)
        
        # Apache 2.4.49 should have version-specific classes
        apache = next(r for r in results if r.detected_technology == "apache")
        assert "Path Traversal" in apache.supported_attack_classes
        assert "RCE" in apache.supported_attack_classes
        assert apache.confidence == 1.0
        
        # Redis should have base classes
        redis = next(r for r in results if r.detected_technology == "redis")
        assert "Unauthenticated Access" in redis.supported_attack_classes
        assert redis.priority_score == 0.9
        
    asyncio.run(run())

def test_reasoner_partial_match():
    reasoner = TechnologyReasoner()
    fingerprints = [{"name": "Microsoft IIS/10.0", "version": "10.0"}]
    
    async def run():
        results = await reasoner.assess(fingerprints)
        # Should not match any specifically but might match something if we added IIS
        # With current mapping, it might be empty or a partial match.
        # Let's check that it doesn't crash.
        assert isinstance(results, list)
        
    asyncio.run(run())

def test_reasoner_unknown_tech_no_ai():
    reasoner = TechnologyReasoner(ai_manager=None)
    fingerprints = [{"name": "UnknownTech-9000", "version": "1.0"}]
    
    async def run():
        results = await reasoner.assess(fingerprints)
        assert len(results) == 0 # Should not produce hypothesis without mapping or AI
        
    asyncio.run(run())

def test_reasoner_unknown_tech_with_ai():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    
    # Mock provider to return a specific JSON
    mock_prov = MagicMock()
    mock_prov.provider_id = "p1"
    async def mock_gen(request):
        return AIResponse(
            content='{"attack_classes": ["Quantum Injection"], "priority_score": 0.99, "reasoning": "It is quantum!"}',
            model_id="m1",
            provider_id="p1"
        )
    mock_prov.generate = mock_gen
    ai_manager.registry.register(mock_prov)
    
    async def mock_route(req, call): return await call(mock_prov, req)
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    reasoner = TechnologyReasoner(ai_manager=ai_manager)
    fingerprints = [{"name": "QuantumTech", "version": "1.0"}]
    
    async def run():
        results = await reasoner.assess(fingerprints)
        assert len(results) == 1
        assert "Quantum Injection" in results[0].supported_attack_classes
        assert results[0].confidence == 0.6
        assert results[0].priority_score == 0.99
        
    asyncio.run(run())

def test_reasoner_conflicting_fingerprints():
    reasoner = TechnologyReasoner()
    # Same asset detected as both Apache and Nginx (conflicting)
    fingerprints = [
        {"name": "Apache", "version": "2.4.49"},
        {"name": "Nginx", "version": "1.18.0"},
    ]
    
    async def run():
        results = await reasoner.assess(fingerprints)
        # Should return assessments for both
        assert len(results) == 2
        techs = [r.detected_technology for r in results]
        assert "apache" in techs
        assert "nginx" in techs
        
    asyncio.run(run())

def test_reasoner_priority_ordering():
    reasoner = TechnologyReasoner()
    fingerprints = [
        {"name": "React", "version": None}, # low priority
        {"name": "Kubernetes", "version": None}, # high priority
    ]
    
    async def run():
        results = await reasoner.assess(fingerprints)
        # Sort by priority score descending
        sorted_res = sorted(results, key=lambda x: x.priority_score, reverse=True)
        assert sorted_res[0].detected_technology == "kubernetes"
        assert sorted_res[1].detected_technology == "react"
        
    asyncio.run(run())
