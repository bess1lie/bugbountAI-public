from __future__ import annotations

from typing import Any, Dict, List, Optional
from framework.approval.manager import ApprovalManager

class ApprovalDashboardView:
    """
    Provides data for the Dashboard UI.
    """
    def __init__(self, manager: ApprovalManager):
        self.manager = manager

    def get_pending_approvals(self) -> List[Dict[str, Any]]:
        requests = self.manager.queue.pop_pending()
        return [r.to_dict() for r in requests]

    def get_approval_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        history = self.manager.storage.get_all_history()
        # Sort by date descending
        history.sort(key=lambda x: x.created_at, reverse=True)
        return [r.to_dict() for r in history[:limit]]

    def get_request_details(self, approval_id: str) -> Optional[Dict[str, Any]]:
        req = self.manager.storage.get_request(approval_id)
        return req.to_dict() if req else None
