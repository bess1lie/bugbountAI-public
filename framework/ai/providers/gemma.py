from __future__ import annotations

import logging
from typing import AsyncGenerator, Optional
from framework.ai.providers.base import AIProvider
from framework.governance.request_guard import guarded_httpx_async_client
from framework.ai.models import AIRequest, AIResponse, AIModel, AIModelType

logger = logging.getLogger(__name__)

class GemmaProvider(AIProvider):
    def __init__(self, provider_id: str, api_key: Optional[str] = None, base_url: Optional[str] = None):
        super().__init__(provider_id, api_key, base_url)
        self._models = {
            "gemma-4": AIModel(
                model_id="gemma-4",
                provider_id=provider_id,
                model_type=AIModelType.MULTIMODAL,
                max_context=131072,
                cost_per_token=0.0,
                supports_tools=True
            ),
            "gemma-3": AIModel(
                model_id="gemma-3",
                provider_id=provider_id,
                model_type=AIModelType.TEXT,
                max_context=65536,
                cost_per_token=0.0,
                supports_tools=False
            ),
        }

    def get_model_info(self, model_id: str) -> AIModel:
        if model_id not in self._models:
            raise ValueError(f"Model {model_id} not supported by {self.provider_id}")
        return self._models[model_id]

    async def generate(self, request: AIRequest) -> AIResponse:
        model = self.get_model_info(request.model_id or "gemma-4")
        
        messages = []
        for turn in request.history:
            messages.append({"role": turn.role, "content": turn.content})
        messages.append({"role": "user", "content": request.prompt})

        payload = {
            "model": model.model_id,
            "messages": messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "stop": request.stop_sequences,
        }

        try:
            async with guarded_httpx_async_client(timeout=60.0) as client:
                response = await client.post(
                    f"{self.base_url}/v1/chat/completions",
                    json=payload,
                    headers={"Authorization": f"Bearer {self.api_key}"} if self.api_key else {},
                )
                response.raise_for_status()
                data = response.json()
                
                choice = data["choices"][0]
                return AIResponse(
                    content=choice["message"]["content"],
                    model_id=model.model_id,
                    provider_id=self.provider_id,
                    tokens_used=data.get("usage", {}).get("total_tokens", 0),
                    finish_reason=choice.get("finish_reason", "stop"),
                    raw_response=data,
                )
        except Exception as e:
            logger.error("GemmaProvider error: %s", e)
            raise

    async def stream(self, request: AIRequest) -> AsyncGenerator[str, None]:
        model = self.get_model_info(request.model_id or "gemma-4")
        payload = {"model": model.model_id, "messages": [{"role": "user", "content": request.prompt}], "stream": True}
        async with guarded_httpx_async_client() as client:
            async with client.stream("POST", f"{self.base_url}/v1/chat/completions", json=payload) as response:
                async for line in response.aiter_lines():
                    if line.startswith("data: "):
                        yield line[6:]

    async def health(self) -> bool:
        try:
            async with guarded_httpx_async_client(timeout=5.0) as client:
                resp = await client.get(f"{self.base_url}/v1/models")
                return resp.status_code == 200
        except Exception:
            return False
