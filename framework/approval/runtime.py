from __future__ import annotations

import logging
from typing import Any
from framework.events.bus import EventBus
from framework.approval.manager import ApprovalManager
from framework.approval.storage import ApprovalStorage
from framework.approval.queue import ApprovalQueue
from framework.approval.policy import ApprovalPolicy

logger = logging.getLogger(__name__)

class ApprovalRuntime:
    """
    Orchestrates the approval flow within the operational runtime.
    """
    def __init__(self, event_bus: EventBus, state_manager: Any):
        self.event_bus = event_bus
        self.storage = ApprovalStorage(state_manager)
        self.queue = ApprovalQueue(self.storage)
        self.policy = ApprovalPolicy()
        self.manager = ApprovalManager(event_bus, self.storage, self.queue, self.policy)
        
        self._setup_subscriptions()

    def _setup_subscriptions(self) -> None:
        # We listen for "APPROVAL_NEEDED" markers in events
        from framework.events.models import EventType
        
        def on_approval_needed(event):
            # If an event indicates that an approval is needed
            if event.payload.get("approval_required"):
                self.manager.request_approval(
                    reason=event.payload.get("reason", "Approval required for action"),
                    target_id=event.target_id,
                    finding_id=event.finding_id,
                    confidence=event.payload.get("confidence", 0.0),
                    source=event.payload.get("source", "CORE_RUNTIME")
                )
        
        # Example: Core might emit a specific event for approval
        # For now we attach to a generic event that might signal this
        self.event_bus.subscribe(EventType.ERROR_OCCURRED, on_approval_needed)

    async def handle_user_decision(self, approval_id: str, decision: str, user: str) -> None:
        """
        Called by the Dashboard/Telegram bridge when a user makes a decision.
        """
        from framework.approval.models import ApprovalStatus
        status = ApprovalStatus.APPROVED if decision == "approve" else ApprovalStatus.REJECTED
        await self.manager.process_decision(approval_id, status, user)
