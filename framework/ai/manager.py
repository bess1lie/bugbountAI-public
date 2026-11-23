from __future__ import annotations

import logging
from typing import AsyncGenerator, Optional

from framework.ai.models import AIResponse, AIConfig
from framework.ai.registry import ProviderRegistry
from framework.ai.router import AIRouter
from framework.ai.prompts import PromptManager
from framework.ai.memory import MemoryManager
from framework.ai.context import ContextBuilder
from framework.ai.compression import ContextCompressor
from framework.ai.cache import AICache
from framework.ai.retry import RetryPolicy
from framework.ai.rate_limit import RateLimiter

logger = logging.getLogger(__name__)

class AIManager:
    def __init__(self, config: AIConfig):
        self.config = config
        self.registry = ProviderRegistry()
        self.router = AIRouter(self.registry, config)
        self.prompts = PromptManager()
        self.memory = MemoryManager()
        self.context = ContextBuilder()
        self.compressor = ContextCompressor(max_tokens=config.compression_threshold)
        self.cache = AICache(enabled=config.cache_enabled)
        self.retry = RetryPolicy(max_attempts=config.retry_attempts)
        self.rate_limiter = RateLimiter()

    def add_provider(self, provider) -> None:
        self.registry.register(provider)

    async def generate(self, session_id: str, prompt_name: Optional[str] = None, 
                       prompt_text: Optional[str] = None, **kwargs) -> AIResponse:
        # 1. Get prompt
        if prompt_name:
            prompt = self.prompts.render(prompt_name, **kwargs)
        elif prompt_text:
            prompt = prompt_text
        else:
            raise ValueError("Either prompt_name or prompt_text must be provided")

        # 2. Get and compress memory
        mem = self.memory.get_memory(session_id)
        history = self.compressor.compress(mem.get_history())

        # 3. Build request
        request = self.context.build_request(prompt, history, **kwargs)
        
        # 4. Check cache
        cached_res = self.cache.get(request)
        if cached_res:
            logger.debug("AI cache hit for session %s", session_id)
            return cached_res

        # 5. Route and execute with retry and rate limit
        async def _call(provider, req):
            provider_id = provider.provider_id
            await self.rate_limiter.wait_if_needed(provider_id)
            return await provider.generate(req)

        response = await self.router.route_with_failover(request, _call)
        
        # 6. Update memory and cache
        mem.add_turn("user", prompt)
        mem.add_turn("assistant", response.content)
        self.cache.set(request, response)

        return response

    async def stream(self, session_id: str, prompt_text: str, **kwargs) -> AsyncGenerator[str, None]:
        # Simpler streaming implementation
        mem = self.memory.get_memory(session_id)
        history = self.compressor.compress(mem.get_history())
        request = self.context.build_request(prompt_text, history, **kwargs)
        
        provider_id = self.router.select_provider(request)
        provider = self.registry.get_provider(provider_id)
        
        if not provider:
            raise RuntimeError("No provider available for streaming")
    
        async for chunk in provider.stream(request):
            yield chunk
        
        # Memory update for stream is trickier, usually requires accumulating the stream
        # For now, we'll leave it to be handled by the caller or a wrapper
