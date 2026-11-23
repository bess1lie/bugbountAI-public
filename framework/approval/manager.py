from __future__ import annotations

import logging
import uuid
from typing import Optional
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType
from framework.approval.models import ApprovalRequest, ApprovalStatus
from framework.approval.storage import ApprovalStorage
from framework.approval.queue import ApprovalQueue
from framework.approval.policy import ApprovalPolicy

logger = logging.getLogger(__name__)

class ApprovalManagerError(Exception):
    pass

class ApprovalManager:
    def __init__(
        self, 
        event_bus: EventBus, 
        storage: ApprovalStorage, 
        queue: ApprovalQueue, 
        policy: ApprovalPolicy
    ):
        self.event_bus = event_bus
        self.storage = storage
        self.queue = queue
        self.policy = policy
        
        self._setup_subscriptions()

    def _setup_subscriptions(self) -> None:
        pass

    def request_approval(self, reason: str, target_id: Optional[str] = None, 
                         finding_id: Optional[str] = None, confidence: float = 0.0, 
                         source: str = "AI_RUNTIME") -> str:
        """
        Creates a new approval request.
        """
        approval_id = f"app_{uuid.uuid4().hex[:8]}"
        
        # Use the policy to get the expiry
        import datetime
        expiry = datetime.datetime.now(datetime.timezone.utc) + \
                 datetime.timedelta(hours=self.policy.default_expiry_hours)
        
        request = ApprovalRequest(
            approval_id=approval_id,
            target_id=target_id,
            finding_id=finding_id,
            reason=reason,
            confidence=confidence,
            request_source=source,
            expires_at=expiry.isoformat()
        )
        
        self.queue.push(request)
        self.storage.save_approval(request)
        
        logger.info("ApprovalManager: request created %s for %s", approval_id, target_id or "global")
        return approval_id

    async def process_decision(self, approval_id: str, decision: ApprovalStatus, approver: str) -> None:
        """
        Processes a user decision (Approve/Reject).
        """
        request = self.storage.get_request(approval_id)
        if not request:
            logger.error("ApprovalManager: request %s not found", approval_id)
            return

        request.status = decision
        request.approver = approver
        from framework.state_manager.models import utcnow
        request.approval_timestamp = utcnow()
        request.updated_at = utcnow()
        
        self.storage.save_approval(request)
        
        # Emit EventBus signal
        event = RuntimeEvent(
            event_type=EventType.TARGET_STARTED if decision == ApprovalStatus.APPROVED else EventType.TARGET_FINISHED,
            payload={
                "approval_id": approval_id,
                "decision": decision.value,
                "approver": approver
            },
            target_id=request.target_id
        )
        await self.event_bus.publish(event)
        logger.info("ApprovalManager: decision %s for %s by %s", decision.value, approval_id, approver)
