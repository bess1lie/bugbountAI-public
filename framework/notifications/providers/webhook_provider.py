from __future__ import annotations

import logging
import time
from typing import Any

from framework.notifications.models import NotificationMessage
from framework.notifications.providers.base_provider import (
    NotificationProviderBase,
    ProviderConfig,
    ProviderHealthStatus,
)

logger = logging.getLogger(__name__)


class WebhookProvider(NotificationProviderBase):
    def __init__(self, url: str, secret: str = "", config: ProviderConfig | None = None):
        super().__init__(config or ProviderConfig())
        self._url = url
        self._secret = secret

    def get_name(self) -> str:
        return "webhook"

    async def send(self, message: NotificationMessage) -> bool:
        if not self._url:
            logger.warning("Webhook URL not configured")
            return False
        if not self.egress_allowed(self._url):
            return False
        return await self._send_with_retry(message)

    async def health_check(self) -> ProviderHealthStatus:
        if not self._url:
            return ProviderHealthStatus(status="unhealthy", error="Webhook URL not configured")
        return ProviderHealthStatus(status="healthy", latency_ms=0.0)

    def _build_payload(self, message: NotificationMessage) -> dict[str, Any]:
        return {
            "event": message.event.value,
            "title": message.title,
            "message": message.message,
            "severity": message.severity.value,
            "timestamp": message.timestamp.isoformat(),
            "metadata": message.metadata,
        }

    async def _send_with_retry(self, message: NotificationMessage) -> bool:
        payload = self._build_payload(message)
        for attempt in range(self.config.retry_count):
            try:
                headers = {"Content-Type": "application/json"}
                if self._secret:
                    headers["X-Webhook-Secret"] = self._secret
                start = time.monotonic()
                resp = self.guarded_request(
                    "POST", self._url, json=payload, headers=headers
                )
                latency = (time.monotonic() - start) * 1000
                self._latency_ms = latency
                if 200 <= resp.status_code < 300:
                    self._last_success_time = time.time()
                    self._last_error = None
                    return True
                return False
            except Exception as e:
                self._last_error = str(e)
                logger.warning("Webhook attempt %d/%d failed: %s", attempt + 1, self.config.retry_count, e)
                if attempt < self.config.retry_count - 1:
                    time.sleep(self.config.retry_delay_seconds * (2 ** attempt))
        return False
