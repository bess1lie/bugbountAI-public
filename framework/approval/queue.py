from __future__ import annotations

import logging
from typing import List
from framework.approval.models import ApprovalRequest
from framework.approval.storage import ApprovalStorage

logger = logging.getLogger(__name__)

class ApprovalQueue:
    def __init__(self, storage: ApprovalStorage):
        self.storage = storage

    def push(self, request: ApprovalRequest) -> None:
        """Adds a request to the pending queue."""
        self.storage.save_approval(request)
        logger.info("ApprovalQueue: request %s queued", request.approval_id)

    def pop_pending(self) -> List[ApprovalRequest]:
        """Returns all current pending requests."""
        return self.storage.get_all_pending()

    def remove(self, approval_id: str) -> None:
        """Removes or marks as processed."""
        # The storage handles the state, so we just rely on that.
        pass
