from __future__ import annotations

import logging
from framework.notifications.service import NotificationManager
from framework.notifications.models import NotificationMessage, Severity, NotificationEvent
from framework.approval.models import ApprovalRequest

logger = logging.getLogger(__name__)

class ApprovalTelegramBridge:
    """
    Bridges Approval requests to Telegram notifications.
    """
    def __init__(self, notification_manager: NotificationManager):
        self.notification_manager = notification_manager

    def send_request(self, request: ApprovalRequest) -> None:
        lines = [
            "⚠️ *Approval Required*",
            f"ID: {request.approval_id}",
            f"Target: {request.target_id or 'N/A'}",
            f"Reason: {request.reason}",
            f"Confidence: {request.confidence:.0%}",
        ]
        
        message = NotificationMessage(
            event=NotificationEvent.BUG_FOUND,
            title="🛠️ Action Required",
            message="\n".join(lines),
            severity=Severity.HIGH,
            metadata={"approval_id": request.approval_id},
            inline_keyboard=[
                [
                    {"text": "✅ Approve", "callback_data": f"approve:{request.approval_id}"},
                    {"text": "❌ Reject", "callback_data": f"reject:{request.approval_id}"},
                ]
            ]
        )
        self.notification_manager.notify(message)
