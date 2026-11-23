
import asyncio
from framework.ai.router import AIRouter
from framework.ai.registry import ProviderRegistry
from framework.ai.models import AIConfig, AIRequest
from framework.ai.providers.base import AIProvider

class MockProv(AIProvider):
    def __init__(self, pid):
        super().__init__(pid)
    async def generate(self, r): return "ok"
    async def stream(self, r): yield ""
    async def health(self): return True
    def get_model_info(self, mid): return None


def test_router_selection():
    reg = ProviderRegistry()
    p1 = MockProv("p1")
    reg.register(p1)
    cfg = AIConfig(primary_provider="p1")
    router = AIRouter(reg, cfg)
    
    req = AIRequest(prompt="hi")
    assert router.select_provider(req) == "p1"


def test_router_failover():
    reg = ProviderRegistry()
    p1 = MockProv("p1")
    p2 = MockProv("p2")
    reg.register(p1)
    reg.register(p2)
    cfg = AIConfig(primary_provider="p1", fallback_providers=["p2"])
    router = AIRouter(reg, cfg)
    
    async def failing_call(p, r):
        if p.provider_id == "p1":
            raise Exception("Fail")
        return "success"
        
    req = AIRequest(prompt="hi")
    res = asyncio.run(router.route_with_failover(req, failing_call))
    assert res == "success"
