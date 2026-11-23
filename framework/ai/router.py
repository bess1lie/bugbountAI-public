from __future__ import annotations

from framework.ai.registry import ProviderRegistry
from framework.ai.models import AIRequest, AIConfig

class AIRouter:
    def __init__(self, registry: ProviderRegistry, config: AIConfig):
        self.registry = registry
        self.config = config

    def select_provider(self, request: AIRequest) -> str:
        # 1. Check if a specific model is requested
        if request.model_id:
            provider = self.registry.get_provider_for_model(request.model_id)
            if provider:
                return provider.provider_id
        
        # 2. Fallback to primary provider
        return self.config.primary_provider

    async def route_with_failover(self, request: AIRequest, call_func):
        # Try primary
        provider_id = self.select_provider(request)
        provider = self.registry.get_provider(provider_id)
        
        try:
            return await call_func(provider, request)
        except Exception as e:
            # Try fallbacks
            for fb_id in self.config.fallback_providers:
                fb_provider = self.registry.get_provider(fb_id)
                if fb_provider:
                    try:
                        return await call_func(fb_provider, request)
                    except Exception:
                        continue
            raise e
