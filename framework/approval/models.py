from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional
from framework.state_manager.models import utcnow

class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"

@dataclass
class ApprovalRequest:
    approval_id: str
    target_id: Optional[str] = None
    finding_id: Optional[str] = None
    task_id: Optional[str] = None
    request_source: str = "unknown"
    reason: str = ""
    confidence: float = 0.0
    status: ApprovalStatus = ApprovalStatus.PENDING
    created_at: str = field(default_factory=utcnow)
    updated_at: str = field(default_factory=utcnow)
    expires_at: Optional[str] = None
    approver: Optional[str] = None
    approval_timestamp: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "target_id": self.target_id,
            "finding_id": self.finding_id,
            "task_id": self.task_id,
            "request_source": self.request_source,
            "reason": self.reason,
            "confidence": self.confidence,
            "status": self.status.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "expires_at": self.expires_at,
            "approver": self.approver,
            "approval_timestamp": self.approval_timestamp,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ApprovalRequest:
        return cls(
            approval_id=data["approval_id"],
            target_id=data.get("target_id"),
            finding_id=data.get("finding_id"),
            task_id=data.get("task_id"),
            request_source=data.get("request_source", "unknown"),
            reason=data.get("reason", ""),
            confidence=data.get("confidence", 0.0),
            status=ApprovalStatus(data["status"]),
            created_at=data.get("created_at", utcnow()),
            updated_at=data.get("updated_at", utcnow()),
            expires_at=data.get("expires_at"),
            approver=data.get("approver"),
            approval_timestamp=data.get("approval_timestamp"),
            metadata=data.get("metadata", {}),
        )
