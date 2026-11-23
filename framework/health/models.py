from __future__ import annotations

from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, Any
from framework.state_manager.models import utcnow

class HealthState(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    WARNING = "warning"
    FAILED = "failed"
    UNKNOWN = "unknown"

@dataclass
class ComponentHealth:
    component_name: str
    state: HealthState = HealthState.UNKNOWN
    last_update: str = field(default_factory=utcnow)
    details: str = ""
    error_count: int = 0
    recovery_attempts: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "component_name": self.component_name,
            "state": self.state.value,
            "last_update": self.last_update,
            "details": self.details,
            "error_count": self.error_count,
            "recovery_attempts": self.recovery_attempts,
        }
