
from framework.ai.cache import AICache
from framework.ai.models import AIRequest, AIResponse

def test_cache_hit_miss():
    cache = AICache(enabled=True)
    req = AIRequest(prompt="hi")
    res = AIResponse(content="ok", model_id="m1", provider_id="p1")
    
    assert cache.get(req) is None
    cache.set(req, res)
    assert cache.get(req) == res
    
    cache.clear()
    assert cache.get(req) is None

def test_cache_disabled():
    cache = AICache(enabled=False)
    req = AIRequest(prompt="hi")
    res = AIResponse(content="ok", model_id="m1", provider_id="p1")
    cache.set(req, res)
    assert cache.get(req) is None
