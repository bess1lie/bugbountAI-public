from __future__ import annotations

from typing import List, Optional
from framework.ai.models import AIRequest, ConversationTurn

class ContextBuilder:
    def __init__(self, system_prompt: str = "You are a helpful AI assistant."):
        self.system_prompt = system_prompt

    def build_request(self, prompt: str, history: List[ConversationTurn], 
                      model_id: Optional[str] = None, **kwargs) -> AIRequest:
        # Filter kwargs to only those allowed by AIRequest
        valid_keys = {"temperature", "max_tokens", "stop_sequences", "tools", "metadata"}
        filtered_kwargs = {k: v for k, v in kwargs.items() if k in valid_keys}
        
        return AIRequest(
            prompt=prompt,
            model_id=model_id,
            history=[ConversationTurn(role="system", content=self.system_prompt)] + history,
            **filtered_kwargs
        )
