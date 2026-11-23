from __future__ import annotations

import hashlib
import json
from typing import Dict, Optional
from framework.ai.models import AIRequest, AIResponse

class AICache:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._cache: Dict[str, AIResponse] = {}

    def _generate_key(self, request: AIRequest) -> str:
        # Create a stable hash of the request
        data = {
            "prompt": request.prompt,
            "model_id": request.model_id,
            "temperature": request.temperature,
            "history": [(t.role, t.content) for t in request.history]
        }
        dump = json.dumps(data, sort_keys=True)
        return hashlib.sha256(dump.encode()).hexdigest()

    def get(self, request: AIRequest) -> Optional[AIResponse]:
        if not self.enabled:
            return None
        return self._cache.get(self._generate_key(request))

    def set(self, request: AIRequest, response: AIResponse) -> None:
        if not self.enabled:
            return
        self._cache[self._generate_key(request)] = response

    def clear(self) -> None:
        self._cache.clear()
