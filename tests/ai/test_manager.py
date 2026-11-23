
import asyncio
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig, AIResponse, AIModel, AIModelType
from framework.ai.providers.base import AIProvider

class MockProv(AIProvider):
    def __init__(self, pid):
        super().__init__(pid)
        self._models = {"m1": AIModel("m1", pid, AIModelType.TEXT, 1024)}
    async def generate(self, r): return AIResponse(content="ok", model_id="m1", provider_id=self.provider_id)
    async def stream(self, r): yield "ok"
    async def health(self): return True
    def get_model_info(self, mid): return self._models[mid]

def test_ai_manager_integration():
    cfg = AIConfig(primary_provider="p1", fallback_providers=["p2"])
    mgr = AIManager(cfg)
    mgr.add_provider(MockProv("p1"))
    mgr.add_provider(MockProv("p2"))
    
    async def run_gen():
        res = await mgr.generate(session_id="s1", prompt_text="Hello")
        return res

    res = asyncio.run(run_gen())
    assert res.content == "ok"
    assert res.provider_id == "p1"
    
    # Test memory persistence
    mem = mgr.memory.get_memory("s1")
    assert len(mem.history) == 2
