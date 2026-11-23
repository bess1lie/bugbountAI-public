from __future__ import annotations
import pytest
from framework.core.llm_client import (
    LLMClient, LLMResult, MockProvider, OpenCodeProvider, ProviderRegistry, CachingMixin,
)

class TestMockProvider:
    @pytest.mark.asyncio
    async def test_generate(self):
        from framework.ai.models import AIRequest
        mp = MockProvider(responses={"__default__": "hello"})
        result = await mp.generate(AIRequest(prompt="test prompt"))
        assert result.content == "hello"
        assert result.provider == "mock"

    @pytest.mark.asyncio
    async def test_generate_json(self):
        from framework.ai.models import AIRequest
        mp = MockProvider(responses={"test": '{"key": "value"}'})
        result = await mp.generate_json(AIRequest(prompt="test"))
        assert result == {"key": "value"}

    def test_count_tokens(self):
        mp = MockProvider()
        assert mp.count_tokens("hello world") == 2

    @pytest.mark.asyncio
    async def test_health(self):
        mp = MockProvider()
        assert await mp.health() is True


class TestProviderRegistry:
    @pytest.mark.asyncio
    async def test_register_and_generate(self):
        reg = ProviderRegistry()
        reg.register("mock", MockProvider(responses={"__default__": "ok"}), fallback_order=0)
        reg.set_fallback_chain(["mock"])
        result = await reg.generate("anything")
        assert result.content == "ok"

    @pytest.mark.asyncio
    async def test_fallback(self):
        reg = ProviderRegistry()
        reg.register("mock1", MockProvider(responses={"__default__": "from mock1"}), fallback_order=0)
        reg.register("mock2", MockProvider(responses={"__default__": "from mock2"}), fallback_order=1)
        reg.set_fallback_chain(["mock1", "mock2"])
        result = await reg.generate("anything")
        assert result.content == "from mock1"

    @pytest.mark.asyncio
    async def test_health_check(self):
        reg = ProviderRegistry()
        reg.register("mock", MockProvider())
        health = await reg.health()
        assert health == {"mock": True}

    def test_list_providers(self):
        reg = ProviderRegistry()
        reg.register("a", MockProvider())
        reg.register("b", MockProvider())
        assert sorted(reg.list_providers()) == ["a", "b"]


class TestCachingMixin:
    def test_cache_hit(self):
        cm = CachingMixin()
        result = LLMResult(content="cached", provider="mock")
        cm._set_cached("prompt", "system", result)
        cached = cm._get_cached("prompt", "system")
        assert cached is not None
        assert cached.content == "cached"
        assert cached.cached is True

    def test_cache_miss(self):
        cm = CachingMixin()
        cached = cm._get_cached("nonexistent", None)
        assert cached is None

    def test_cache_eviction(self):
        cm = CachingMixin(cache_size=2)
        for i in range(3):
            cm._set_cached(f"prompt_{i}", None, LLMResult(content=str(i), provider="mock"))
        assert cm._get_cached("prompt_0", None) is None
        assert cm._get_cached("prompt_2", None) is not None


class TestLLMClient:
    @pytest.mark.asyncio
    async def test_default_uses_mock(self):
        client = LLMClient()
        result = await client.generate("test")
        assert result.provider == "opencode" or result.provider == "mock"

    @pytest.mark.asyncio
    async def test_with_single_provider(self):
        mp = MockProvider(responses={"__default__": "direct"})
        client = LLMClient(provider=mp)
        result = await client.generate("test")
        assert result.content == "direct"

    @pytest.mark.asyncio
    async def test_with_registry(self):
        reg = ProviderRegistry()
        reg.register("mock", MockProvider(responses={"__default__": "registry"}), fallback_order=0)
        reg.set_fallback_chain(["mock"])
        client = LLMClient(provider=reg)
        result = await client.generate("test")
        assert result.content == "registry"

    @pytest.mark.asyncio
    async def test_generate_json(self):
        mp = MockProvider(responses={"test": '{"key": "val"}'})
        client = LLMClient(provider=mp)
        result = await client.generate_json("test")
        assert result == {"key": "val"}

    @pytest.mark.asyncio
    async def test_caching(self):
        mp = MockProvider(responses={"__default__": "cached_response"})
        client = LLMClient(provider=mp, cache_size=10)
        r1 = await client.generate("cached")
        r2 = await client.generate("cached")
        assert r1.content == r2.content

    @pytest.mark.asyncio
    async def test_clear_cache(self):
        mp = MockProvider(responses={"__default__": "data"})
        client = LLMClient(provider=mp, cache_size=10)
        await client.generate("test")
        client.clear_cache()
        assert client.count_tokens("test") > 0

    @pytest.mark.asyncio
    async def test_health(self):
        mp = MockProvider(responses={"__default__": "ok"})
        client = LLMClient(provider=mp)
        health = await client.health()
        assert isinstance(health, dict)

    def test_count_tokens(self):
        mp = MockProvider()
        client = LLMClient(provider=mp)
        assert client.count_tokens("one two three") == 3


class TestOpenCodeProvider:
    @pytest.mark.asyncio
    async def test_no_binary_found(self):
        """OpenCodeProvider should handle missing binary gracefully."""
        provider = OpenCodeProvider()
        provider._cmd = None
        result = await provider.generate("test")
        assert "not available" in result.content

    @pytest.mark.asyncio
    async def test_health_no_binary(self):
        provider = OpenCodeProvider()
        provider._cmd = None
        assert not await provider.health()
