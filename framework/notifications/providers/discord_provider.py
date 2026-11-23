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


class DiscordProvider(NotificationProviderBase):
    def __init__(self, webhook_url: str, config: ProviderConfig | None = None):
        super().__init__(config or ProviderConfig())
        self._webhook_url = webhook_url

    def get_name(self) -> str:
        return "discord"

    async def send(self, message: NotificationMessage) -> bool:
        if not self._webhook_url:
            logger.warning("Discord webhook URL not configured")
            return False
        if not self.egress_allowed(self._webhook_url):
            return False

        payload = self._build_payload(message)
        return await self._send_with_retry(payload)

    async def health_check(self) -> ProviderHealthStatus:
        if not self._webhook_url:
            return ProviderHealthStatus(status="unhealthy", error="Webhook URL not configured")
        return ProviderHealthStatus(status="healthy", latency_ms=0.0)

    def _build_payload(self, message: NotificationMessage) -> dict[str, Any]:
        color_map = {
            "critical": 0xFF0000,
            "high": 0xFF6600,
            "medium": 0xFFAA00,
            "low": 0x0066FF,
            "info": 0x808080,
        }
        embed = {
            "title": message.title,
            "description": message.message[:2000],
            "color": color_map.get(message.severity.value, 0x808080),
            "timestamp": message.timestamp.isoformat(),
        }
        if message.metadata:
            fields = []
            for key, value in list(message.metadata.items())[:10]:
                fields.append({
                    "name": key,
                    "value": str(value)[:500],
                    "inline": True,
                })
            if fields:
                embed["fields"] = fields
        return {"embeds": [embed]}

    async def _send_with_retry(self, payload: dict[str, Any]) -> bool:
        for attempt in range(self.config.retry_count):
            try:
                start = time.monotonic()
                resp = self.guarded_request(
                    "POST", self._webhook_url, json=payload,
                    headers={"Content-Type": "application/json"},
                )
                latency = (time.monotonic() - start) * 1000
                self._latency_ms = latency
                if resp.status_code in (200, 204):
                    self._last_success_time = time.time()
                    self._last_error = None
                    return True
                return False
            except Exception as e:
                self._last_error = str(e)
                logger.warning("Discord send attempt %d/%d failed: %s", attempt + 1, self.config.retry_count, e)
                if attempt < self.config.retry_count - 1:
                    time.sleep(self.config.retry_delay_seconds * (2 ** attempt))
        return False
