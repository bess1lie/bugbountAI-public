from __future__ import annotations

from abc import ABC, abstractmethod
from typing import AsyncGenerator, Optional
from framework.ai.models import AIRequest, AIResponse, AIModel

class AIProvider(ABC):
    def __init__(self, provider_id: str, api_key: Optional[str] = None, base_url: Optional[str] = None):
        self.provider_id = provider_id
        self.api_key = api_key
        self.base_url = base_url

    @abstractmethod
    async def generate(self, request: AIRequest) -> AIResponse:
        """Synchronous generation of a response."""
        pass

    @abstractmethod
    def stream(self, request: AIRequest) -> AsyncGenerator[str, None]:
        """Streaming generation of a response."""
        pass

    @abstractmethod
    async def health(self) -> bool:
        """Check if the provider is healthy and available."""
        pass

    @abstractmethod
    def get_model_info(self, model_id: str) -> AIModel:
        """Get metadata for a specific model."""
        pass

    def max_context(self, model_id: str) -> int:
        return self.get_model_info(model_id).max_context

    def cost(self, model_id: str) -> float:
        return self.get_model_info(model_id).cost_per_token

    def supports_tools(self, model_id: str) -> bool:
        return self.get_model_info(model_id).supports_tools
