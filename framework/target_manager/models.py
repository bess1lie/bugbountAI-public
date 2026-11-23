from __future__ import annotations

import logging
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional

from framework.state_manager.models import utcnow

logger = logging.getLogger(__name__)


class TargetState(str, Enum):
    NEW = "NEW"
    QUEUED = "QUEUED"
    SCANNING = "SCANNING"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


@dataclass
class TargetMetadata:
    discovery_source: str = "unknown"
    discovered_at: str = field(default_factory=utcnow)

@dataclass
class Target:
    target_id: str
    domain: str
    base_url: str
    program: str
    scope: str
    priority: float = 0.0
    risk_score: float = 0.0
    tags: List[str] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    technology_stack: List[str] = field(default_factory=list)
    metadata: TargetMetadata = field(default_factory=TargetMetadata)
    status: TargetState = TargetState.NEW
    created_at: str = field(default_factory=utcnow)
    updated_at: str = field(default_factory=utcnow)
    retry_counter: int = 0
    failure_history: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_id": self.target_id,
            "domain": self.domain,
            "base_url": self.base_url,
            "program": self.program,
            "scope": self.scope,
            "priority": self.priority,
            "risk_score": self.risk_score,
            "tags": self.tags,
            "groups": self.groups,
            "technology_stack": self.technology_stack,
            "metadata": asdict(self.metadata),
            "status": self.status.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "retry_counter": self.retry_counter,
            "failure_history": self.failure_history,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Target:
        meta_data = data.get("metadata", {})
        return cls(
            target_id=data["target_id"],
            domain=data["domain"],
            base_url=data["base_url"],
            program=data["program"],
            scope=data["scope"],
            priority=data.get("priority", 0.0),
            risk_score=data.get("risk_score", 0.0),
            tags=data.get("tags", []),
            groups=data.get("groups", []),
            technology_stack=data.get("technology_stack", []),
            metadata=TargetMetadata(**meta_data),
            status=TargetState(data["status"]),
            created_at=data.get("created_at", utcnow()),
            updated_at=data.get("updated_at", utcnow()),
            retry_counter=data.get("retry_counter", 0),
            failure_history=data.get("failure_history", []),
        )
