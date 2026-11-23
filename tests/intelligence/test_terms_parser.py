
import asyncio
from unittest.mock import AsyncMock, MagicMock
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse
from framework.intelligence.terms_parser import TermsParser

class MockAIProvider:
    async def generate(self, request):
        if "HackerOne" in request.prompt:
            return AIResponse(
                content='{"allowed_testing": ["Web Apps"], "forbidden_testing": ["DoS"], "automation_restrictions": ["Limit to 1 req/s"], "rate_limit_restrictions": ["1 req/s"], "disclosure_policy": "Private", "third_party_restrictions": ["No SaaS"], "social_engineering_restrictions": ["Forbidden"], "physical_testing_restrictions": ["Forbidden"], "reporting_requirements": ["Detailed PoC"], "safe_harbor": "Standard Safe Harbor"}',
                model_id="m1",
                provider_id="p1"
            )
        if "Bugcrowd" in request.prompt:
            return AIResponse(
                content='{"allowed_testing": ["API"], "forbidden_testing": ["Phishing"], "automation_restrictions": [], "rate_limit_restrictions": [], "disclosure_policy": "Public", "third_party_restrictions": [], "social_engineering_restrictions": ["Forbidden"], "physical_testing_restrictions": ["Forbidden"], "reporting_requirements": ["CVD"], "safe_harbor": "None"}',
                model_id="m1",
                provider_id="p1"
            )
        if "Empty" in request.prompt:
            return AIResponse(content="No terms found", model_id="m1", provider_id="p1")
        return AIResponse(content="{}", model_id="m1", provider_id="p1")

def test_terms_parser_h1_style():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    mock_prov = MockAIProvider()
    provider_mock = MagicMock()
    provider_mock.provider_id = "p1"
    provider_mock.generate = mock_prov.generate
    ai_manager.registry.register(provider_mock)
    async def mock_route(req, call): return await call(provider_mock, req)
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    parser = TermsParser(ai_manager)
    async def run():
        policy = "HackerOne style policy: Allowed Web Apps. No DoS. Limit to 1 req/s. Private disclosure."
        terms = await parser.parse(policy)
        assert "Web Apps" in terms.allowed_testing
        assert "DoS" in terms.forbidden_testing
        assert "Limit to 1 req/s" in terms.automation_restrictions
        assert terms.disclosure_policy == "Private"
        assert "Standard Safe Harbor" in terms.safe_harbor
    asyncio.run(run())

def test_terms_parser_bugcrowd_style():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    mock_prov = MockAIProvider()
    provider_mock = MagicMock()
    provider_mock.provider_id = "p1"
    provider_mock.generate = mock_prov.generate
    ai_manager.registry.register(provider_mock)
    async def mock_route(req, call): return await call(provider_mock, req)
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    parser = TermsParser(ai_manager)
    async def run():
        policy = "Bugcrowd style: API testing ok. Phishing forbidden. Public disclosure."
        terms = await parser.parse(policy)
        assert "API" in terms.allowed_testing
        assert "Phishing" in terms.forbidden_testing
        assert terms.disclosure_policy == "Public"
    asyncio.run(run())

def test_terms_parser_empty_input():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    parser = TermsParser(ai_manager)
    async def run():
        terms = await parser.parse("")
        assert terms.allowed_testing == []
        assert terms.disclosure_policy == ""
    asyncio.run(run())

def test_terms_parser_invalid_ai_output():
    config = AIConfig(primary_provider="p1")
    ai_manager = AIManager(config)
    async def bad_generate(request):
        return AIResponse(content="Not JSON", model_id="m1", provider_id="p1")
    provider_mock = MagicMock()
    provider_mock.provider_id = "p1"
    provider_mock.generate = bad_generate
    ai_manager.registry.register(provider_mock)
    async def mock_route(req, call): return await call(provider_mock, req)
    ai_manager.router.route_with_failover = AsyncMock(side_effect=mock_route)

    parser = TermsParser(ai_manager)
    async def run():
        terms = await parser.parse("Some text")
        assert terms.allowed_testing == []
        assert terms.disclosure_policy == ""
    asyncio.run(run())
