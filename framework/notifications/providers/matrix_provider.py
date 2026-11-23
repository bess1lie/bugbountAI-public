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


class MatrixProvider(NotificationProviderBase):
    def __init__(self, homeserver_url: str, access_token: str, room_id: str, config: ProviderConfig | None = None):
        super().__init__(config or ProviderConfig())
        self._homeserver_url = homeserver_url.rstrip("/")
        self._access_token = access_token
        self._room_id = room_id

    def get_name(self) -> str:
        return "matrix"

    async def send(self, message: NotificationMessage) -> bool:
        if not self._homeserver_url or not self._access_token:
            logger.warning("Matrix credentials not configured")
            return False
        if not self.egress_allowed(f"{self._homeserver_url}/_matrix/client/v3/"):
            return False
        return await self._send_with_retry(message)

    async def health_check(self) -> ProviderHealthStatus:
        if not self._homeserver_url or not self._access_token:
            return ProviderHealthStatus(status="unhealthy", error="Matrix credentials not configured")
        if not self.egress_allowed(f"{self._homeserver_url}/_matrix/client/v3/", "GET"):
            return ProviderHealthStatus(status="unhealthy", error=self._last_error or "egress denied")
        try:
            url = f"{self._homeserver_url}/_matrix/client/v3/account/whoami"
            resp = self.guarded_request(
                "GET", url, headers={"Authorization": f"Bearer {self._access_token}"}
            )
            if resp.status_code == 200:
                return ProviderHealthStatus(status="healthy", latency_ms=0.0)
            return ProviderHealthStatus(status="unhealthy", error=f"HTTP {resp.status_code}")
        except Exception as e:
            return ProviderHealthStatus(status="unhealthy", error=str(e))

    def _build_payload(self, message: NotificationMessage) -> dict[str, Any]:
        formatted = f"<b>{message.title}</b><br/>{message.message}"
        return {
            "msgtype": "m.text",
            "body": f"{message.title}\n\n{message.message}",
            "format": "org.matrix.custom.html",
            "formatted_body": formatted,
        }

    async def _send_with_retry(self, message: NotificationMessage) -> bool:
        payload = self._build_payload(message)
        url = f"{self._homeserver_url}/_matrix/client/v3/rooms/{self._room_id}/send/m.room.message"
        for attempt in range(self.config.retry_count):
            try:
                start = time.monotonic()
                resp = self.guarded_request(
                    "POST", url, json=payload,
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {self._access_token}",
                    },
                )
                latency = (time.monotonic() - start) * 1000
                self._latency_ms = latency
                if resp.status_code == 200:
                    self._last_success_time = time.time()
                    self._last_error = None
                    return True
                return False
            except Exception as e:
                self._last_error = str(e)
                logger.warning("Matrix attempt %d/%d failed: %s", attempt + 1, self.config.retry_count, e)
                if attempt < self.config.retry_count - 1:
                    time.sleep(self.config.retry_delay_seconds * (2 ** attempt))
        return False
