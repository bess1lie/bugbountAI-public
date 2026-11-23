from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Callable
from framework.events.models import RuntimeEvent
from framework.notifications.models import Severity

@dataclass
class NotificationFilter:
    name: str
    predicate: Callable[[RuntimeEvent], bool]

class NotificationFilterEngine:
    def __init__(self):
        self._filters: List[NotificationFilter] = []

    def add_filter(self, name: str, predicate: Callable[[RuntimeEvent], bool]) -> None:
        self._filters.append(NotificationFilter(name, predicate))

    def should_notify(self, event: RuntimeEvent, context: Dict[str, Any]) -> bool:
        for filt in self._filters:
            if not filt.predicate(event):
                return False
        return True

def severity_filter(min_severity: Severity):
    severity_map = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    def predicate(event: RuntimeEvent) -> bool:
        event_severity = event.payload.get("severity", "info")
        # Handle Enum or string
        sev_val = event_severity.value if hasattr(event_severity, "value") else event_severity
        
        actual_val = severity_map.get(sev_val, 0)
        return actual_val >= severity_map[min_severity]
    return predicate

def target_filter(allowed_targets: List[str]):
    def predicate(event: RuntimeEvent) -> bool:
        return event.target_id in allowed_targets or not allowed_targets
    return predicate

def program_filter(allowed_programs: List[str]):
    def predicate(event: RuntimeEvent) -> bool:
        program = event.payload.get("program", "")
        return program in allowed_programs or not allowed_programs
    return predicate
