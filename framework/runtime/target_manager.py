from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from framework.state_manager.models import utcnow

logger = logging.getLogger(__name__)


class TargetState(str, Enum):
    NEW = "NEW"
    QUEUED = "QUEUED"
    SCANNING = "SCANNING"
    PAUSED = "PAUSED"
    WAITING = "WAITING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


@dataclass
class Target:
    target_id: str
    domain: str
    scope: str
    program: str
    priority: float = 0.0
    risk_score: float = 0.0
    technology_stack: List[str] = field(default_factory=list)
    last_scan_time: Optional[str] = None
    findings_count: int = 0
    confidence_history: List[float] = field(default_factory=list)
    retry_counter: int = 0
    tags: List[str] = field(default_factory=list)
    state: TargetState = TargetState.NEW
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utcnow)
    updated_at: str = field(default_factory=utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_id": self.target_id,
            "domain": self.domain,
            "scope": self.scope,
            "program": self.program,
            "priority": self.priority,
            "risk_score": self.risk_score,
            "technology_stack": self.technology_stack,
            "last_scan_time": self.last_scan_time,
            "findings_count": self.findings_count,
            "confidence_history": self.confidence_history,
            "retry_counter": self.retry_counter,
            "tags": self.tags,
            "state": self.state.value,
            "metadata": self.metadata,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Target:
        return cls(
            target_id=data["target_id"],
            domain=data["domain"],
            scope=data["scope"],
            program=data["program"],
            priority=data.get("priority", 0.0),
            risk_score=data.get("risk_score", 0.0),
            technology_stack=data.get("technology_stack", []),
            last_scan_time=data.get("last_scan_time"),
            findings_count=data.get("findings_count", 0),
            confidence_history=data.get("confidence_history", []),
            retry_counter=data.get("retry_counter", 0),
            tags=data.get("tags", []),
            state=TargetState(data["state"]),
            metadata=data.get("metadata", {}),
            created_at=data.get("created_at", utcnow()),
            updated_at=data.get("updated_at", utcnow()),
        )
