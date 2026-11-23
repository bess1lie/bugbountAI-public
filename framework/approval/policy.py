from __future__ import annotations

from framework.approval.models import ApprovalRequest

class ApprovalPolicy:
    """
    Defines rules for when approval is required and how it expires.
    """
    def __init__(self, default_expiry_hours: int = 24):
        self.default_expiry_hours = default_expiry_hours

    def calculate_expiry(self, request: ApprovalRequest) -> str:
        import datetime
        expiry = datetime.datetime.now(datetime.timezone.utc) + \
                 datetime.timedelta(hours=self.default_expiry_hours)
        return expiry.isoformat()

    def should_auto_expire(self, request: ApprovalRequest) -> bool:
        import datetime
        if not request.expires_at:
            return False
        return datetime.datetime.now(datetime.timezone.utc).isoformat() > request.expires_at
