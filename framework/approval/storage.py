from __future__ import annotations

import logging
from typing import List, Optional
from framework.state_manager.manager import StateManager, Role
from framework.approval.models import ApprovalRequest

logger = logging.getLogger(__name__)

class ApprovalStorage:
    def __init__(self, state_manager: StateManager):
        self.state = state_manager
        self._storage_file = "approval_state.json"

    def save_approval(self, request: ApprovalRequest) -> None:
        try:
            data = self.state.read(self._storage_file) or {}
            approvals = data.get("approvals", {})
            approvals[request.approval_id] = request.to_dict()
            self.state.write(self._storage_file, {"approvals": approvals}, Role.ANALYST, 
                             reason=f"Approval {request.approval_id} updated to {request.status.value}")
        except Exception as e:
            logger.error("ApprovalStorage: failed to save request %s: %s", request.approval_id, e)

    def get_request(self, approval_id: str) -> Optional[ApprovalRequest]:
        try:
            data = self.state.read(self._storage_file)
            if not data:
                return None
            approvals = data.get("approvals", {})
            if approval_id in approvals:
                return ApprovalRequest.from_dict(approvals[approval_id])
        except Exception as e:
            logger.error("ApprovalStorage: failed to get request %s: %s", approval_id, e)
        return None

    def get_all_pending(self) -> List[ApprovalRequest]:
        try:
            data = self.state.read(self._storage_file)
            if not data:
                return []
            approvals = data.get("approvals", {})
            return [ApprovalRequest.from_dict(v) for k, v in approvals.items() 
                    if v["status"] == "pending"]
        except Exception as e:
            logger.error("ApprovalStorage: failed to get pending requests: %s", e)
            return []

    def get_all_history(self) -> List[ApprovalRequest]:
        try:
            data = self.state.read(self._storage_file)
            if not data:
                return []
            approvals = data.get("approvals", {})
            return [ApprovalRequest.from_dict(v) for v in approvals.values()]
        except Exception as e:
            logger.error("ApprovalStorage: failed to get approval history: %s", e)
            return []
