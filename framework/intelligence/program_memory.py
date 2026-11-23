from __future__ import annotations
import logging
from typing import Any

logger = logging.getLogger(__name__)

class ProgramMemory:
    """
    Stub implementation of Program Memory.
    Provides basic storage for program-specific lessons and history.
    """
    def __init__(self, state_manager: Any):
        self.state = state_manager
        self.memory_file = "program_memory.json"

    async def store_lesson(self, program_id: str, lesson: str):
        logger.info("ProgramMemory: storing lesson for %s: %s", program_id, lesson)
        memory = self.state.read(self.memory_file) or {"lessons": {}}
        if program_id not in memory["lessons"]:
            memory["lessons"][program_id] = []
        memory["lessons"][program_id].append(lesson)
        self.state.write(self.memory_file, memory, "system", reason="Update program memory")

    async def get_lessons(self, program_id: str) -> list[str]:
        memory = self.state.read(self.memory_file) or {"lessons": {}}
        return memory["lessons"].get(program_id, [])
