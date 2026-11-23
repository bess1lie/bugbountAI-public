from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional
import time


class TaskStatus(Enum):
    QUEUED = "queued"
    RUNNING = "running"
    FAILED = "failed"
    EXHAUSTED = "exhausted"


class Phase(Enum):
    QUEUED = "queued"
    INITIALIZING = "initializing"
    RECON = "recon"
    TECH_DISCOVERY = "tech_discovery"
    ATTACK_SURFACE = "attack_surface"
    HYPOTHESIS_GENERATION = "hypothesis_generation"
    ACTIVE_TESTING = "active_testing"
    VERIFICATION = "verification"
    REPORTING = "reporting"
    EXHAUSTED = "exhausted"
    BLOCKED = "blocked"
    FAILED = "failed"


PHASE_ORDER: list[Phase] = [
    Phase.QUEUED,
    Phase.INITIALIZING,
    Phase.RECON,
    Phase.TECH_DISCOVERY,
    Phase.ATTACK_SURFACE,
    Phase.HYPOTHESIS_GENERATION,
    Phase.ACTIVE_TESTING,
    Phase.VERIFICATION,
    Phase.REPORTING,
    Phase.EXHAUSTED,
]


def transition_allowed(current: Phase, next_phase: Phase) -> bool:
    """Returns True if moving from current to next_phase is a valid forward transition."""
    if current == next_phase:
        return True
    if current == Phase.BLOCKED and next_phase != Phase.FAILED:
        return False
    if current == Phase.FAILED:
        return False
    if current == Phase.EXHAUSTED:
        return False
    try:
        cur_idx = PHASE_ORDER.index(current)
        next_idx = PHASE_ORDER.index(next_phase)
        return next_idx > cur_idx
    except ValueError:
        return False


@dataclass
class Task:
    program_name: str
    priority: int
    status: TaskStatus = TaskStatus.QUEUED
    phase: Phase = Phase.QUEUED
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["phase"] = self.phase.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Task":
        data["status"] = TaskStatus(data["status"])
        data["phase"] = Phase(data.get("phase", "queued"))
        return cls(**data)


class TaskQueue:
    """
    Manages the queue of programs/tasks for the agent.
    Uses StateManager for persistence.
    """

    def __init__(self, state_manager: Any):
        self.state_manager = state_manager
        self._load()

    def _load(self) -> None:
        tasks_data = self.state_manager.get("task_queue", [])
        self._tasks: List[Task] = [Task.from_dict(t) for t in tasks_data]

    def _save(self) -> None:
        self.state_manager.set("task_queue", [t.to_dict() for t in self._tasks])

    def add_task(self, task: Task) -> None:
        """Adds a new task to the queue."""
        if any(t.program_name == task.program_name for t in self._tasks):
            return  # Avoid duplicates
        self._tasks.append(task)
        self._save()

    def get_next(self) -> Optional[Task]:
        """Gets the highest priority queued task."""
        queued_tasks = [t for t in self._tasks if t.status == TaskStatus.QUEUED]
        if not queued_tasks:
            return None
        # Sort by priority (descending) and then creation time (ascending)
        queued_tasks.sort(key=lambda x: (-x.priority, x.created_at))
        return queued_tasks[0]

    def update_status(self, program_name: str, status: TaskStatus) -> None:
        """Updates the status of a task."""
        for t in self._tasks:
            if t.program_name == program_name:
                t.status = status
                t.updated_at = time.time()
                self._save()
                return
        raise ValueError(f"Task {program_name} not found in queue")

    def get_phase(self, program_name: str) -> Phase:
        """Gets the current phase of a task."""
        for t in self._tasks:
            if t.program_name == program_name:
                return t.phase
        raise ValueError(f"Task {program_name} not found in queue")

    def set_phase(self, program_name: str, phase: Phase) -> bool:
        """Transitions a task to the given phase if allowed. Returns True on success."""
        for t in self._tasks:
            if t.program_name == program_name:
                if not transition_allowed(t.phase, phase):
                    return False
                t.phase = phase
                t.updated_at = time.time()
                self._save()
                return True
        raise ValueError(f"Task {program_name} not found in queue")

    def advance_phase(self, program_name: str) -> Phase | None:
        """Advances a task to the next phase in the lifecycle. Returns the new phase or None if exhausted."""
        for t in self._tasks:
            if t.program_name == program_name:
                try:
                    cur_idx = PHASE_ORDER.index(t.phase)
                    if cur_idx >= len(PHASE_ORDER) - 1:
                        return None
                    next_phase = PHASE_ORDER[cur_idx + 1]
                    t.phase = next_phase
                    t.updated_at = time.time()
                    self._save()
                    return next_phase
                except ValueError:
                    return None
        raise ValueError(f"Task {program_name} not found in queue")

    def remove_task(self, program_name: str) -> None:
        """Removes a task from the queue."""
        self._tasks = [t for t in self._tasks if t.program_name != program_name]
        self._save()

    def get_all_tasks(self) -> List[Task]:
        """Returns all tasks in the queue."""
        return self._tasks.copy()

    def clear(self) -> None:
        """Clears the entire queue."""
        self._tasks = []
        self._save()
