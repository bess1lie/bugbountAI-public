from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class ApprovalRequest:
    action_type: str
    target: str
    reason: str
    requested_at: str = ""
    status: str = "pending"
    approved_at: str | None = None
    approved_by: str | None = None
    rejection_reason: str | None = None


class ApprovalTracker:
    def __init__(self, pending_path: str | Path = "governance/pending_approval.md"):
        self.pending_path = Path(pending_path)

    def request_approval(self, action_type: str, target: str, reason: str) -> ApprovalRequest:
        req = ApprovalRequest(
            action_type=action_type,
            target=target,
            reason=reason,
            requested_at=datetime.now(timezone.utc).isoformat(),
        )
        self._append_request(req)
        logger.info("Approval requested: %s on %s (%s)", action_type, target, reason)
        return req

    def _append_request(self, req: ApprovalRequest) -> None:
        self.pending_path.parent.mkdir(parents=True, exist_ok=True)
        line = (
            f"- **{req.action_type}** | target: {req.target} | "
            f"requested: {req.requested_at} | reason: {req.reason} | status: {req.status}\n"
        )
        with open(str(self.pending_path), "a") as f:
            f.write(line)

    def check_status(self, action_type: str, target: str) -> ApprovalRequest | None:
        if not self.pending_path.exists():
            return None
        content = self.pending_path.read_text()
        for line in content.splitlines():
            if action_type in line and target in line:
                parts = line.strip().lstrip("- ").split(" | ")
                status = "pending"
                reason = ""
                requested_at = ""
                for part in parts:
                    if part.startswith("status: "):
                        status = part.replace("status: ", "")
                    elif part.startswith("reason: "):
                        reason = part.replace("reason: ", "")
                    elif part.startswith("requested: "):
                        requested_at = part.replace("requested: ", "")
                return ApprovalRequest(
                    action_type=action_type,
                    target=target,
                    reason=reason,
                    requested_at=requested_at,
                    status=status,
                )
        return None

    def is_approved(self, action_type: str, target: str) -> bool:
        req = self.check_status(action_type, target)
        return req is not None and req.status == "approved"

    def clear_approved(self, action_type: str, target: str) -> None:
        if not self.pending_path.exists():
            return
        content = self.pending_path.read_text()
        lines = content.splitlines()
        filtered = [
            line for line in lines
            if not (action_type in line and target in line and "status: approved" in line)
        ]
        self.pending_path.write_text("\n".join(filtered) + "\n")
