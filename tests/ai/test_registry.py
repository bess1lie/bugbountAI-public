
from framework.ai.registry import ProviderRegistry
from framework.ai.providers.base import AIProvider
from framework.ai.models import AIModel, AIModelType

class MockProv(AIProvider):
    def __init__(self, pid):
        super().__init__(pid)
        self._models = {"m1": AIModel("m1", pid, AIModelType.TEXT, 1024)}
    async def generate(self, r): pass
    async def stream(self, r): yield ""
    async def health(self): return True
    def get_model_info(self, mid): return self._models[mid]

def test_registry_basic():
    reg = ProviderRegistry()
    p = MockProv("p1")
    reg.register(p)
    assert reg.get_provider("p1") == p
    assert reg.get_provider_for_model("m1") == p
    assert "p1" in reg.list_providers()
    assert "m1" in reg.list_models()

def test_registry_missing():
    reg = ProviderRegistry()
    assert reg.get_provider("none") is None
    assert reg.get_provider_for_model("none") is None
