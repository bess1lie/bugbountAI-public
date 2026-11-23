from __future__ import annotations

from typing import List
from framework.ai.models import ConversationTurn

class ContextCompressor:
    def __init__(self, max_tokens: int = 4096):
        self.max_tokens = max_tokens

    def compress(self, history: List[ConversationTurn]) -> List[ConversationTurn]:
        # Basic compression: Token estimation (heuristic: 1 token approx 4 chars)
        current_chars = sum(len(turn.content) for turn in history)
        max_chars = self.max_tokens * 4
        
        if current_chars <= max_chars:
            return history

        if not history:
            return []
        
        system_prompt = history[0] if history[0].role == "system" else None
        
        # Store recent turns separately to maintain system prompt at index 0
        recent_turns: list[ConversationTurn] = []
        remaining_chars = max_chars - (len(system_prompt.content) if system_prompt else 0)
        
        for turn in reversed(history[1:] if system_prompt else history):
            if len(turn.content) <= remaining_chars:
                recent_turns.insert(0, turn)
                remaining_chars -= len(turn.content)
            else:
                break
        
        return ([system_prompt] if system_prompt else []) + recent_turns
