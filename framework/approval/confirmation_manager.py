from __future__ import annotations

import logging
from datetime import datetime, timezone, timedelta
from typing import Any

from framework.state_manager.manager import StateManager
from framework.state_manager.models import TaskStatus, Role
from framework.notifications.models import NotificationMessage, NotificationEvent, Severity

logger = logging.getLogger(__name__)

class ConfirmationManager:
    """
    Manages human-in-the-loop confirmation for active vulnerability tests.
    """
    
    TIMEOUT_HOURS = 12

    def __init__(self, state_manager: StateManager, notification_service: Any):
        self.state = state_manager
        self.notifier = notification_service

    async def request_confirmation(self, task_id: str, hypothesis: Any) -> bool:
        """
        Sends a confirmation request to the user via Telegram and sets task to AWAITING_APPROVAL.
        """
        # 1. Create TG message
        # We use the lean confidence details
        conf_score = getattr(hypothesis, "confidence", 0.0)
        evidence = getattr(hypothesis, "evidence", [])
        target = getattr(hypothesis, "target", "Unknown")
        vuln_type = getattr(hypothesis, "vulnerability_type", "Unknown")
        
        # Format evidence for the message
        evidence_text = "\n".join([f"• {e['text']}" for e in evidence[:3]])
        
        message = NotificationMessage(
            event=NotificationEvent.HIGH_CONFIDENCE_FINDING,
            title="⚠️ Запрос на активную проверку",
            message= (
                f"Цель: {target}\n"
                f"Тип: {vuln_type}\n"
                f"Confidence: {conf_score:.0%}\n\n"
                f"Почему:\n{evidence_text}"
            ),
            severity=Severity.HIGH,
            metadata={"task_id": task_id},
            inline_keyboard=[
                [
                    {"text": "✅ Да, проверить", "callback_data": f"confirm_yes:{task_id}"},
                    {"text": "❌ Нет, игнорировать", "callback_data": f"confirm_no:{task_id}"}
                ]
            ]
        )
        
        # 2. Send notification
        await self.notifier.notify(message)
        
        # 3. Update state to AWAITING_APPROVAL
        self._set_task_status(task_id, TaskStatus.AWAITING_APPROVAL)
        
        return True

    def handle_confirmation(self, task_id: str, approved: bool) -> str:
        """
        Handles the user's decision from Telegram.
        """
        if approved:
            self._set_task_status(task_id, TaskStatus.SELECTED)
            return "Approved"
        else:
            self._set_task_status(task_id, TaskStatus.REJECTED)
            # Also log to FP log
            from framework.state_manager.fp_log import FPLogManager
            fp_log = FPLogManager()
            # We need to fetch hypothesis details to log it
            # For now, just log a generic rejection
            fp_log.add_fp(task_id, "manual_rejection", "User rejected active test")
            return "Rejected"

    def check_timeouts(self) -> int:
        """
        Checks for tasks that have been AWAITING_APPROVAL for too long.
        Returns count of deferred tasks.
        """
        deferred_count = 0
        try:
            state = self.state.read("task_queue.json")
        except Exception:
            return 0
        queue = state.get("queue", {}).get("structure", []) if isinstance(state.get("queue"), dict) else []
        
        now = datetime.now(timezone.utc)
        
        for task in queue:
            status = task.get("status", {}).get("current")
            entered_at_str = task.get("status", {}).get("entered_at")
            
            if status == TaskStatus.AWAITING_APPROVAL and entered_at_str:
                entered_at = datetime.fromisoformat(entered_at_str)
                if now - entered_at > timedelta(hours=self.TIMEOUT_HOURS):
                    # Defer task
                    task["status"]["current"] = "DEFERRED"
                    task["status"]["entered_at"] = now.isoformat()
                    deferred_count += 1
                    
        if deferred_count > 0:
            self.state.write("task_queue.json", state, Role.PLANNER, reason=f"Deferred {deferred_count} timed-out tasks")
            
        return deferred_count

    def _set_task_status(self, task_id: str, status: TaskStatus) -> None:
        state = self.state.read("task_queue.json")
        queue = state.get("queue", {}).get("structure", []) if isinstance(state.get("queue"), dict) else []
        
        for task in queue:
            if task.get("identity", {}).get("task_id") == task_id:
                task["status"]["current"] = status
                task["status"]["entered_at"] = datetime.now(timezone.utc).isoformat()
                break
        
        self.state.write("task_queue.json", state, Role.PLANNER, reason=f"Task {task_id} transitioned to {status}")
