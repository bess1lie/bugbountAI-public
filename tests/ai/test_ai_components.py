
import pytest
import asyncio
import time
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse, AIModel, AIModelType, ConversationTurn
from framework.ai.providers.base import AIProvider
from framework.ai.prompts import PromptManager
from framework.ai.memory import ConversationMemory
from framework.ai.compression import ContextCompressor
from framework.ai.cache import AICache
from framework.ai.retry import RetryPolicy
from framework.ai.rate_limit import RateLimiter

# --- Mocks ---
class MockAIProvider(AIProvider):
    def __init__(self, provider_id: str, fail_count: int = 0):
        super().__init__(provider_id)
        self.fail_count = fail_count
        self._call_count = 0
        self._models = {
            "test-model": AIModel(
                model_id="test-model",
                provider_id=provider_id,
                model_type=AIModelType.TEXT,
                max_context=4096,
                cost_per_token=0.01
            )
        }

    def get_model_info(self, model_id: str):
        return self._models[model_id]

    async def generate(self, request):
        self._call_count += 1
        if self._call_count <= self.fail_count:
            raise Exception("Simulated Provider Failure")
        return AIResponse(
            content=f"Response from {self.provider_id}",
            model_id="test-model",
            provider_id=self.provider_id,
            tokens_used=100
        )

    async def stream(self, request):
        yield "Chunk"

    async def health(self):
        return True

# --- Component Tests ---

def test_prompt_manager():
    pm = PromptManager()
    pm.register("greet", "Hello {name}!", "Greeting")
    
    # Valid render
    assert pm.render("greet", name="Alice") == "Hello Alice!"
    
    # Missing variable
    with pytest.raises(KeyError):
        pm.render("greet")
        
    # Missing template
    with pytest.raises(ValueError):
        pm.render("none")

def test_memory_window():
    mem = ConversationMemory("s1", max_turns=2)
    mem.add_turn("user", "1")
    mem.add_turn("assistant", "2")
    mem.add_turn("user", "3")
    
    history = mem.get_history()
    assert len(history) == 2
    assert history[0].content == "2"
    assert history[1].content == "3"

def test_context_compression():
    # 10 tokens approx 40 chars
    compressor = ContextCompressor(max_tokens=10)
    history = [
        ConversationTurn(role="system", content="System Prompt"), # 13
        ConversationTurn(role="user", content="A" * 100),         # 100
        ConversationTurn(role="user", content="B" * 100),         # 100
        ConversationTurn(role="user", content="Short Msg"),       # 9
    ]
    
    compressed = compressor.compress(history)
    assert len(compressed) < len(history)
    assert compressed[0].role == "system"
    assert compressed[-1].content == "Short Msg"

def test_ai_cache():
    cache = AICache(enabled=True)
    from framework.ai.models import AIRequest
    req = AIRequest(prompt="test")
    res = AIResponse(content="ok", model_id="m1", provider_id="p1")
    
    assert cache.get(req) is None
    cache.set(req, res)
    assert cache.get(req) == res
    
    cache.clear()
    assert cache.get(req) is None

def test_retry_policy():
    policy = RetryPolicy(max_attempts=3, backoff_factor=0.1)
    count = 0
    async def fail_then_win():
        nonlocal count
        count += 1
        if count < 2:
            raise Exception("fail")
        return "win"
    
    res = asyncio.run(policy.execute(fail_then_win))
    assert res == "win"
    assert count == 2

def test_rate_limiter():
    limiter = RateLimiter(requests_per_minute=60) # 1s interval
    start = time.monotonic()
    async def run():
        await limiter.wait_if_needed("p1")
        await limiter.wait_if_needed("p1")
    asyncio.run(run())
    end = time.monotonic()
    assert end - start >= 1.0

def test_failover_logic():
    config = AIConfig(primary_provider="p1", fallback_providers=["p2"])
    manager = AIManager(config)
    
    p1 = MockAIProvider("p1", fail_count=1) # Fails once
    p2 = MockAIProvider("p2")
    manager.add_provider(p1)
    manager.add_provider(p2)
    
    async def run():
        # First call: p1 fails -> routes to p2
        res1 = await manager.generate(session_id="s1", prompt_text="hi")
        # Second call: p1 now healthy (fail_count spent) -> routes to p1
        res2 = await manager.generate(session_id="s1", prompt_text="hi")
        return res1, res2
        
    res1, res2 = asyncio.run(run())
    assert res1.provider_id == "p2"
    assert res2.provider_id == "p1"

def test_cost_accounting():
    config = AIConfig(primary_provider="p1")
    manager = AIManager(config)
    p1 = MockAIProvider("p1")
    manager.add_provider(p1)
    
    res = asyncio.run(manager.generate(session_id="s1", prompt_text="hi"))
    model = p1.get_model_info("test-model")
    cost = res.tokens_used * model.cost_per_token
    assert cost == 100 * 0.01
