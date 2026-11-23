from __future__ import annotations

from typing import Dict, Optional
from framework.ai.providers.base import AIProvider

class ProviderRegistry:
    def __init__(self):
        self._providers: Dict[str, AIProvider] = {}
        self._models: Dict[str, AIProvider] = {}

    def register(self, provider: AIProvider) -> None:
        self._providers[provider.provider_id] = provider
        # Map supported models to this provider
        # In a real scenario, we'd fetch the list of models from the provider
        # For now, we'll use the internal model list if it exists
        if hasattr(provider, '_models'):
            for model_id in provider._models:
                self._models[model_id] = provider

    def get_provider(self, provider_id: str) -> Optional[AIProvider]:
        return self._providers.get(provider_id)

    def get_provider_for_model(self, model_id: str) -> Optional[AIProvider]:
        return self._models.get(model_id)

    def list_providers(self) -> list[str]:
        return list(self._providers.keys())

    def list_models(self) -> list[str]:
        return list(self._models.keys())
