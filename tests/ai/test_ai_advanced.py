
import pytest
import asyncio
import time
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse, AIModel, AIModelType, AIRequest
from framework.ai.providers.base import AIProvider
from framework.ai.providers.gemma import GemmaProvider
from framework.ai.memory import MemoryManager

# --- Real Provider Test (Smoketest) ---
def test_real_gemma_provider():
    import os
    api_key = os.environ.get("GEMMA_API_KEY")
    base_url = os.environ.get("GEMMA_BASE_URL", "https://api.gemma.ai/v1")
    
    if not api_key:
        pytest.skip("GEMMA_API_KEY not set, skipping real API test")
    
    async def run():
        provider = GemmaProvider("gemma-real", api_key=api_key, base_url=base_url)
        request = AIRequest(prompt="Ping")
        response = await provider.generate(request)
        assert response.content is not None
        assert response.provider_id == "gemma-real"
        
    asyncio.run(run())

# --- Advanced Cache Test ---
def test_cache_parameter_sensitivity():
    from framework.ai.cache import AICache
    cache = AICache(enabled=True)
    
    req1 = AIRequest(prompt="hi", temperature=0.2, model_id="m1")
    res1 = AIResponse(content="res1", model_id="m1", provider_id="p1")
    cache.set(req1, res1)
    
    req2 = AIRequest(prompt="hi", temperature=0.8, model_id="m1")
    assert cache.get(req2) is None
    
    req3 = AIRequest(prompt="hi", temperature=0.2, model_id="m2")
    assert cache.get(req3) is None
    
    req4 = AIRequest(prompt="hi", temperature=0.2, model_id="m1")
    assert cache.get(req4) == res1

# --- Memory Eviction Test ---
def test_memory_management_lifecycle():
    mgr = MemoryManager()
    mgr.get_memory("sess-A").add_turn("user", "hi")
    mgr.get_memory("sess-B").add_turn("user", "hi")
    mgr.get_memory("sess-C").add_turn("user", "hi")
    
    mgr.delete_session("sess-B")
    
    assert len(mgr.get_memory("sess-A").history) == 1
    assert len(mgr.get_memory("sess-C").history) == 1
    assert len(mgr.get_memory("sess-B").history) == 0

# --- Compression Edge Case ---
def test_compression_extreme_system_prompt():
    from framework.ai.compression import ContextCompressor
    from framework.ai.models import ConversationTurn
    
    compressor = ContextCompressor(max_tokens=10)
    history = [
        ConversationTurn(role="system", content="This is a very long system prompt!"), 
        ConversationTurn(role="user", content="Message 1: " + "a"*100),
        ConversationTurn(role="user", content="Message 2: " + "b"*100),
        ConversationTurn(role="user", content="Short"),
    ]
    
    compressed = compressor.compress(history)
    assert compressed[0].role == "system"
    assert len(compressed) >= 1

# --- Heavy Load Rate Limiter Test ---
def test_rate_limiter_concurrency():
    from framework.ai.rate_limit import RateLimiter
    limiter = RateLimiter(requests_per_minute=100)
    
    async def call():
        await limiter.wait_if_needed("p1")
        return True
        
    async def run():
        start = time.monotonic()
        results = await asyncio.gather(*[call() for _ in range(10)])
        end = time.monotonic()
        return results, end - start
    
    results, duration = asyncio.run(run())
    assert all(results)
    assert duration >= 9 * (60.0 / 100.0)

# --- Router Full-Cycle Failover ---
def test_router_recovery_cycle():
    from framework.ai.router import AIRouter
    from framework.ai.registry import ProviderRegistry
    from framework.ai.models import AIRequest
    
    reg = ProviderRegistry()
    
    class FailProv(AIProvider):
        def __init__(self, pid, fail=True):
            super().__init__(pid)
            self.fail = fail
        async def generate(self, r):
            if self.fail:
                raise Exception("Fail")
            return AIResponse(content="ok", model_id="m1", provider_id=self.provider_id)
        async def stream(self, r): yield ""
        async def health(self): return not self.fail
        def get_model_info(self, mid): return AIModel("m1", self.provider_id, AIModelType.TEXT, 1024)

    p1 = FailProv("p1", fail=True)
    p2 = FailProv("p2", fail=True)
    p3 = FailProv("p3", fail=False)
    
    reg.register(p1)
    reg.register(p2)
    reg.register(p3)
    cfg = AIConfig(primary_provider="p1", fallback_providers=["p2", "p3"])
    router = AIRouter(reg, cfg)
    
    async def run():
        async def call(p, r): return await p.generate(r)
        
        # 1. p1, p2 fail -> should hit p3
        res = await router.route_with_failover(AIRequest(prompt="hi"), call)
        assert res.provider_id == "p3"
        
        # 2. Primary p1 recovers
        p1.fail = False
        res = await router.route_with_failover(AIRequest(prompt="hi"), call)
        assert res.provider_id == "p1"
        
    asyncio.run(run())

# --- Full E2E Integration Logic Test ---
def test_e2e_runtime_flow():
    from framework.ai.models import AIConfig
    
    cfg = AIConfig(primary_provider="main")
    ai_manager = AIManager(cfg)
    
    class MockProv(AIProvider):
        def __init__(self, pid): 
            super().__init__(pid)
            self.pid = pid
        def get_model_info(self, mid): return AIModel("m1", self.pid, AIModelType.TEXT, 1024)
        async def generate(self, r): return AIResponse(content="VULNERABILITY_FOUND", model_id="m1", provider_id=self.pid)
        async def stream(self, r): yield ""
        async def health(self): return True

    ai_manager.add_provider(MockProv("main"))
    
    session_id = "target-1"
    prompt = "Analyze this response for SQLi"
    
    res = asyncio.run(ai_manager.generate(session_id=session_id, prompt_text=prompt))
    assert "VULNERABILITY_FOUND" in res.content
    
    decision = "EXECUTE_EXPLOIT" if "VULNERABILITY_FOUND" in res.content else "IDLE"
    assert decision == "EXECUTE_EXPLOIT"
