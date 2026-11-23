from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any
from framework.ai.models import AIRequest

logger = logging.getLogger(__name__)


@dataclass
class LLMResult:
    content: str
    provider: str
    model: str | None = None
    usage: dict[str, Any] | None = None
    cached: bool = False


class LLMProvider(ABC):
    def __init__(self, provider_id: str):
        self.provider_id = provider_id

    @abstractmethod
    async def generate(self, request: AIRequest) -> LLMResult:
        ...

    @abstractmethod
    async def generate_json(self, request: AIRequest) -> dict[str, Any]:
        ...

    @abstractmethod
    def count_tokens(self, text: str) -> int:
        ...

    async def health(self) -> bool:
        try:
            # Create a dummy request for health check
            from framework.ai.models import AIRequest
            await self.generate(AIRequest(prompt="ping"))
            return True
        except Exception:
            return False


class MockProvider(LLMProvider):
    def __init__(self, responses: dict[str, Any] | None = None):
        super().__init__("mock")
        self.responses = responses or {}

    async def generate(self, request: AIRequest) -> LLMResult:
        logger.warning("MockProvider: returning canned response (no real LLM configured)")
        prompt = request.prompt
        for key, val in self.responses.items():
            if key in prompt:
                return LLMResult(content=val, provider="mock", model="mock")
        return LLMResult(
            content=self.responses.get("__default__", "Mock response: no real LLM available"),
            provider="mock",
            model="mock",
        )

    async def generate_json(self, request: AIRequest) -> dict[str, Any]:
        raw = await self.generate(request)
        try:
            return json.loads(raw.content)
        except json.JSONDecodeError:
            return {"_mock_note": "Failed to parse as JSON", "_raw": raw.content}

    def count_tokens(self, text: str) -> int:
        return len(text.split())


class OpenAIProvider(LLMProvider):
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str = "gpt-4o-mini",
        timeout: float = 60.0,
    ):
        super().__init__("openai")
        from framework.governance.request_guard import guarded_httpx_async_client

        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.model = model or os.environ.get("LLM_MODEL", "gpt-4o-mini")
        # Third-party LLM endpoints are not in the default campaign scope.  The
        # guarded client refuses them before a socket is opened; only an
        # explicitly scoped endpoint can ever receive a request.
        self._http = guarded_httpx_async_client(timeout=timeout)

    async def generate(self, request: AIRequest) -> LLMResult:
        messages = []
        for turn in request.history:
            messages.append({"role": turn.role, "content": turn.content})
        messages.append({"role": "user", "content": request.prompt})

        resp = await self._http.post(
            f"{self.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "messages": messages,
                "temperature": request.temperature,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        choice = data["choices"][0]
        return LLMResult(
            content=choice["message"]["content"],
            provider="openai",
            model=data.get("model", self.model),
            usage=data.get("usage"),
        )

    async def generate_json(self, request: AIRequest) -> dict[str, Any]:
        messages = []
        for turn in request.history:
            messages.append({"role": turn.role, "content": turn.content})
        messages.append({"role": "user", "content": request.prompt})

        resp = await self._http.post(
            f"{self.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "messages": messages,
                "response_format": {"type": "json_object"},
                "temperature": request.temperature,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        choice = data["choices"][0]
        content = choice["message"]["content"]
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            logger.warning("OpenAIProvider: response is not valid JSON, returning raw as dict")
            return {"_raw": content}
        return parsed

    def count_tokens(self, text: str) -> int:
        return len(text.split())


class OpenCodeProvider(LLMProvider):
    def __init__(self, model: str = "big-pickle", timeout: float = 120.0):
        super().__init__("opencode")
        self.model = model
        self.timeout = timeout
        self._cmd: str | None = None
        self._find_opencode()

    def _find_opencode(self) -> None:
        import shutil
        self._cmd = shutil.which("opencode")
        if not self._cmd:
            logger.warning("OpenCodeProvider: opencode binary not found in PATH")

    async def generate(self, request: AIRequest) -> LLMResult:
        if not self._cmd:
            return LLMResult(
                content="OpenCode CLI not available",
                provider="opencode",
                model=self.model,
            )
        
        # Combine history and prompt for the CLI
        full_prompt = ""
        for turn in request.history:
            full_prompt += f"{turn.role}: {turn.content}\n"
        full_prompt += f"user: {request.prompt}"
        
        try:
            result = subprocess.run(
                [self._cmd, "run", full_prompt],
                capture_output=True, text=True, timeout=self.timeout,
            )
            content = result.stdout.strip() or result.stderr.strip() or "No output"
            return LLMResult(content=content, provider="opencode", model=self.model)
        except subprocess.TimeoutExpired:
            return LLMResult(content="OpenCode provider timed out", provider="opencode", model=self.model)
        except FileNotFoundError:
            return LLMResult(content="OpenCode CLI not found", provider="opencode", model=self.model)

    async def generate_json(self, request: AIRequest) -> dict[str, Any]:
        raw = await self.generate(request)
        content = raw.content.strip()
        # Strip markdown code fences if present
        for fence in ("```json", "```"):
            if content.startswith(fence):
                content = content[len(fence):].strip()
            if content.endswith("```"):
                content = content[:-3].strip()
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return {"_raw": raw.content}

    def count_tokens(self, text: str) -> int:
        return len(text.split())

    async def health(self) -> bool:
        return self._cmd is not None


class ProviderRegistry:
    def __init__(self):
        self._providers: dict[str, LLMProvider] = {}
        self._fallback_chain: list[str] = []

    def register(self, name: str, provider: LLMProvider, fallback_order: int = 0) -> None:
        self._providers[name] = provider
        if name not in self._fallback_chain:
            self._fallback_chain.insert(fallback_order, name)

    def set_fallback_chain(self, names: list[str]) -> None:
        self._fallback_chain = [n for n in names if n in self._providers]

    def get(self, name: str) -> LLMProvider | None:
        return self._providers.get(name)

    async def generate(self, prompt: str, system: str | None = None) -> LLMResult:
        # This method is now legacy and should probably be updated to use AIRequest
        # But for backward compatibility, we wrap it.
        from framework.ai.models import AIRequest, ConversationTurn
        history = []
        if system:
            history.append(ConversationTurn(role="system", content=system))
        req = AIRequest(prompt=prompt, history=history)
        
        last_error: str | None = None
        for provider_name in self._fallback_chain:
            provider = self._providers.get(provider_name)
            if provider is None:
                continue
            try:
                if not await provider.health():
                    logger.warning("Provider %s health check failed, skipping", provider_name)
                    continue
                logger.info("ProviderRegistry: trying %s", provider_name)
                return await provider.generate(req)
            except Exception as e:
                last_error = str(e)
                logger.warning("Provider %s failed: %s", provider_name, e)
                continue
        logger.error("All providers failed: %s", last_error)
        return LLMResult(content=f"All providers failed: {last_error}", provider="none")

    async def generate_json(self, prompt: str, system: str | None = None) -> dict[str, Any]:
        # Use generate and try to parse
        result = await self.generate(prompt, system)
        content = result.content.strip()
        # Strip ANSI escape codes
        import re as _re
        content = _re.sub(r'\x1b\[[0-9;]*m', '', content).strip()
        # Strip markdown code fences
        for fence in ("```json", "```"):
            if content.startswith(fence):
                content = content[len(fence):].strip()
            if content.endswith("```"):
                content = content[:-3].strip()
        # Find first JSON array or object if text precedes it
        first_brace = content.find("[")
        first_curly = content.find("{")
        if first_brace >= 0 and (first_curly < 0 or first_brace < first_curly):
            content = content[first_brace:]
        elif first_curly >= 0:
            content = content[first_curly:]
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return {"_error": "Failed to parse JSON", "_raw": result.content}

    async def health(self) -> dict[str, bool]:
        return {name: await provider.health() for name, provider in self._providers.items()}

    def list_providers(self) -> list[str]:
        return list(self._providers.keys())


class CachingMixin:
    def __init__(self, cache_size: int = 100):
        self._cache: dict[str, LLMResult] = {}
        self._cache_size = cache_size

    def _cache_key(self, prompt: str, system: str | None = None) -> str:
        raw = f"{system or ''}|{prompt}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def _get_cached(self, prompt: str, system: str | None = None) -> LLMResult | None:
        key = self._cache_key(prompt, system)
        return self._cache.get(key)

    def _set_cached(self, prompt: str, system: str | None, result: LLMResult) -> None:
        key = self._cache_key(prompt, system)
        if len(self._cache) >= self._cache_size:
            oldest = next(iter(self._cache))
            del self._cache[oldest]
        result.cached = True
        self._cache[key] = result


class LLMClient:
    def __init__(self, provider: LLMProvider | ProviderRegistry | None = None,
                 cache_size: int = 100, use_cache: bool = True):
        self._registry: ProviderRegistry | None = None
        self._single_provider: LLMProvider | None = None
        self._use_cache = use_cache
        self._cache_mixin = CachingMixin(cache_size) if use_cache else None

        if provider is None:
            self._setup_default()
        elif isinstance(provider, ProviderRegistry):
            self._registry = provider
        else:
            self._single_provider = provider

    def _setup_default(self) -> None:
        registry = ProviderRegistry()

        if os.environ.get("OPENAI_API_KEY"):
            registry.register("opencode", OpenCodeProvider(), fallback_order=0)
            registry.register("openai", OpenAIProvider(), fallback_order=1)
            registry.register("mock", MockProvider(responses={
                "__default__": json.dumps({"note": "All upstream providers failed"}),
            }), fallback_order=2)
            registry.set_fallback_chain(["opencode", "openai", "mock"])
        else:
            registry.register("opencode", OpenCodeProvider(), fallback_order=0)
            registry.register("mock", MockProvider(responses={
                "__default__": json.dumps({"note": "No real LLM configured. Set OPENAI_API_KEY."}),
            }), fallback_order=1)
            registry.set_fallback_chain(["opencode", "mock"])

        self._registry = registry

    @property
    def provider(self) -> LLMProvider:
        if self._single_provider:
            return self._single_provider
        return MockProvider()

    async def generate(self, prompt: str, system: str | None = None) -> LLMResult:
        if self._use_cache and self._cache_mixin:
            cached = self._cache_mixin._get_cached(prompt, system)
            if cached is not None:
                logger.info("LLMClient: returning cached result")
                return cached
        
        from framework.ai.models import AIRequest, ConversationTurn
        history = []
        if system:
            history.append(ConversationTurn(role="system", content=system))
        req = AIRequest(prompt=prompt, history=history)
        
        if self._registry:
            result = await self._registry.generate(prompt, system)
        elif self._single_provider:
            result = await self._single_provider.generate(req)
        else:
            result = await MockProvider().generate(req)
        
        if self._use_cache and self._cache_mixin:
            self._cache_mixin._set_cached(prompt, system, result)
        return result

    async def generate_json(self, prompt: str, system: str | None = None) -> dict[str, Any]:
        raw = await self.generate(prompt, system)
        content = raw.content.strip()
        import re as _re
        content = _re.sub(r'\x1b\[[0-9;]*m', '', content).strip()
        for fence in ("```json", "```"):
            if content.startswith(fence):
                content = content[len(fence):].strip()
            if content.endswith("```"):
                content = content[:-3].strip()
        first_brace = content.find("[")
        first_curly = content.find("{")
        if first_brace >= 0 and (first_curly < 0 or first_brace < first_curly):
            content = content[first_brace:]
        elif first_curly >= 0:
            content = content[first_curly:]
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return {"_error": "Failed to parse LLM output as JSON", "_raw": raw.content}

    def count_tokens(self, text: str) -> int:
        provider = self._single_provider or MockProvider()
        if self._registry:
            for name in self._registry._fallback_chain:
                p = self._registry._providers.get(name)
                if p:
                    return p.count_tokens(text)
        return provider.count_tokens(text)

    async def health(self) -> dict[str, bool]:
        if self._registry:
            return await self._registry.health()
        return {"default": True}

    def clear_cache(self) -> None:
        if self._cache_mixin:
            self._cache_mixin._cache.clear()
