from __future__ import annotations

from typing import List, Dict, Optional
from framework.ai.models import ConversationTurn
from framework.core.audit_utils import log_creation

class ConversationMemory:
    def __init__(self, session_id: str, max_turns: int = 20):
        self.session_id = session_id
        self.max_turns = max_turns
        self.history: List[ConversationTurn] = []

    def add_turn(self, role: str, content: str, metadata: Optional[Dict] = None) -> None:
        turn = ConversationTurn(role=role, content=content, metadata=metadata or {})
        self.history.append(turn)
        
        # Maintain window size
        if len(self.history) > self.max_turns:
            self.history.pop(0)

    def get_history(self, limit: Optional[int] = None) -> List[ConversationTurn]:
        if limit:
            return self.history[-limit:]
        return self.history

    def clear(self) -> None:
        self.history.clear()

class MemoryManager:
    def __init__(self):
        self._sessions: Dict[str, ConversationMemory] = {}

    def get_memory(self, session_id: str) -> ConversationMemory:
        if session_id not in self._sessions:
            self._sessions[session_id] = ConversationMemory(session_id)
            log_creation("ConversationMemory", session_id, "MemoryManager")
        return self._sessions[session_id]

    def delete_session(self, session_id: str) -> None:
        if session_id in self._sessions:
            del self._sessions[session_id]
