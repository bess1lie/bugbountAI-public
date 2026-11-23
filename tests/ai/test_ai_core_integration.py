
import asyncio
from unittest.mock import patch
from framework.ai.manager import AIManager
from framework.ai.models import AIConfig
from framework.ai.providers.base import AIProvider
from framework.ai.models import AIResponse, AIModel, AIModelType

class IntegrationProvider(AIProvider):
    def __init__(self, pid):
        super().__init__(pid)
        self._models = {"gpt-4": AIModel("gpt-4", pid, AIModelType.TEXT, 8192)}
    def get_model_info(self, mid): return self._models[mid]
    async def generate(self, r): return AIResponse(content="SENSITIVE_DATA_FOUND", model_id="gpt-4", provider_id=self.provider_id)
    async def stream(self, r): yield "ok"
    async def health(self): return True

def test_ai_runtime_core_loop():
    config = AIConfig(primary_provider="main")
    ai_manager = AIManager(config)
    ai_manager.add_provider(IntegrationProvider("main"))
    
    async def run_loop():
        session_id = "task-123"
        prompt = "Analyze the following response for vulnerabilities: <http 200 OK>"
        response = await ai_manager.generate(session_id=session_id, prompt_text=prompt)
        assert "SENSITIVE_DATA_FOUND" in response.content
        mem = ai_manager.memory.get_memory(session_id)
        assert len(mem.history) == 2
        decision = "EXECUTE_EXPLOIT" if "SENSITIVE_DATA_FOUND" in response.content else "IDLE"
        assert decision == "EXECUTE_EXPLOIT"

    asyncio.run(run_loop())

def test_multi_session_isolation():
    config = AIConfig(primary_provider="main")
    ai_manager = AIManager(config)
    ai_manager.add_provider(IntegrationProvider("main"))
    
    async def run_sessions():
        await ai_manager.generate(session_id="sess-A", prompt_text="I am A")
        await ai_manager.generate(session_id="sess-B", prompt_text="I am B")
        mem_a = ai_manager.memory.get_memory("sess-A")
        mem_b = ai_manager.memory.get_memory("sess-B")
        assert mem_a.history[0].content == "I am A"
        assert mem_b.history[0].content == "I am B"
        assert mem_a != mem_b

    asyncio.run(run_sessions())

def test_integration_cache_cycle():
    config = AIConfig(primary_provider="main", cache_enabled=True)
    ai_manager = AIManager(config)
    prov = IntegrationProvider("main")
    ai_manager.add_provider(prov)
    
    async def run_cache():
        # To test cache, we must use the SAME request.
        # AIManager.generate updates memory, which changes the request hash.
        # So we use two different sessions with the same prompt and NO history.
        
        with patch.object(prov, 'generate', wraps=prov.generate) as mock_gen:
            # Session 1
            await ai_manager.generate(session_id="s1", prompt_text="cache-me")
            assert mock_gen.call_count == 1
            
            # Session 2: Same prompt, no history (since it's a new session)
            # This should hit the cache because the prompt is the same and history is empty for both.
            await ai_manager.generate(session_id="s2", prompt_text="cache-me")
            assert mock_gen.call_count == 1

    asyncio.run(run_cache())
