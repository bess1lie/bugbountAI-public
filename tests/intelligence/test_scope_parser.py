
import asyncio
from unittest.mock import AsyncMock, MagicMock
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse
from framework.intelligence.scope_parser import ScopeParser

class MockAIProvider:
    async def generate(self, request):
        if "Standard Policy" in request.prompt:
            return AIResponse(
                content='{"in_scope_assets": ["example.com", "*.example.com"], "out_of_scope_assets": ["dev.example.com"], "constraints": ["No DoS"]}',
                model_id="m1",
                provider_id="p1"
            )
        if "Empty Policy" in request.prompt:
            return AIResponse(content="No scope found", model_id="m1", provider_id="p1")
        return AIResponse(content="{}", model_id="m1", provider_id="p1")

def test_scope_parser_standard_policy():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    
    mock_prov = MockAIProvider()
    # Create a mock provider that behaves like a real one
    provider_mock = MagicMock()
    provider_mock.provider_id = "p1"
    provider_mock.generate = mock_prov.generate
    
    ai_manager.registry.register(provider_mock)
    
    # Fix: The lambda must be async and await the call
    async def mock_route(req, call):
        return await call(provider_mock, req)
    
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    parser = ScopeParser(ai_manager)
    
    async def run():
        policy = "Standard Policy: Assets include example.com. Dev is out of scope. No DoS allowed."
        scope = await parser.parse(policy)
        
        assert "example.com" in scope.in_scope_assets
        assert "dev.example.com" in scope.out_of_scope_assets
        assert "No DoS" in scope.constraints
        assert scope.raw_policy == policy

    asyncio.run(run())

def test_scope_parser_empty_input():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    parser = ScopeParser(ai_manager)
    
    async def run():
        scope = await parser.parse("")
        assert scope.in_scope_assets == []
        assert scope.raw_policy == ""

    asyncio.run(run())

def test_scope_parser_malformed_ai_response():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    
    async def bad_generate(request):
        return AIResponse(content="I cannot find any scope here", model_id="m1", provider_id="p1")
    
    provider_mock = MagicMock()
    provider_mock.provider_id = "p1"
    provider_mock.generate = bad_generate
    ai_manager.registry.register(provider_mock)
    
    async def mock_route(req, call):
        return await call(provider_mock, req)
    
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    parser = ScopeParser(ai_manager)
    
    async def run():
        scope = await parser.parse("Some random text")
        assert scope.in_scope_assets == []
        assert scope.out_of_scope_assets == []
        assert scope.constraints == []

    asyncio.run(run())
