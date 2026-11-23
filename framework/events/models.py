from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional
from framework.state_manager.models import utcnow

class EventType(str, Enum):
    # Target Lifecycle
    TARGET_DISCOVERED = "target_discovered"
    TARGET_QUEUED = "target_queued"
    TARGET_STARTED = "target_started"
    TARGET_PAUSED = "target_paused"
    TARGET_FINISHED = "target_finished"
    
    # Finding Lifecycle
    FINDING_CREATED = "finding_created"
    FINDING_VALIDATED = "finding_validated"
    FINDING_REJECTED = "finding_rejected"
    
    # Evidence
    EVIDENCE_CREATED = "evidence_created"
    
    # Reports
    REPORT_GENERATED = "report_generated"
    
    # Operational
    RECOVERY_STARTED = "recovery_started"
    RECOVERY_FINISHED = "recovery_finished"
    NOTIFICATION_SENT = "notification_sent"
    
    # Pipeline/Infrastructure
    PIPELINE_STARTED = "pipeline_started"
    PIPELINE_FINISHED = "pipeline_finished"
    SCHEDULER_STARTED = "scheduler_started"
    SCHEDULER_FINISHED = "scheduler_finished"
    
    # System
    ERROR_OCCURRED = "error_occurred"
    CORE_FAILURE = "core_failure"
    CHECKPOINT_CREATED = "checkpoint_created"
    SYSTEM_HALT = "system_halt"
    SHUTDOWN_REQUEST = "shutdown_request"

@dataclass
class RuntimeEvent:
    event_type: EventType
    payload: Dict[str, Any]
    
    # Metadata for correlation and tracking
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utcnow)
    priority: int = 0  # Higher = more urgent
    
    # Contextual IDs
    target_id: Optional[str] = None
    finding_id: Optional[str] = None
    pipeline_id: Optional[str] = None
    task_id: Optional[str] = None
    
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type.value,
            "payload": self.payload,
            "correlation_id": self.correlation_id,
            "timestamp": self.timestamp,
            "priority": self.priority,
            "target_id": self.target_id,
            "finding_id": self.finding_id,
            "pipeline_id": self.pipeline_id,
            "task_id": self.task_id,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> RuntimeEvent:
        return cls(
            event_type=EventType(data["event_type"]),
            payload=data["payload"],
            event_id=data["event_id"],
            correlation_id=data["correlation_id"],
            timestamp=data["timestamp"],
            priority=data.get("priority", 0),
            target_id=data.get("target_id"),
            finding_id=data.get("finding_id"),
            pipeline_id=data.get("pipeline_id"),
            task_id=data.get("task_id"),
            metadata=data.get("metadata", {}),
        )
