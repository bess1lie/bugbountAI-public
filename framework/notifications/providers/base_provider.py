from __future__ import annotations

import logging
from abc import abstractmethod
from dataclasses import dataclass, field
from typing import Any

import httpx

from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import (
    OutOfScopeError,
    get_request_guard,
    guarded_httpx_async_client,
    guarded_httpx_client,
)
from framework.notifications.provider import NotificationProvider
from framework.notifications.models import NotificationMessage, ProviderHealthStatus

logger = logging.getLogger(__name__)

NOTIFICATION_EGRESS_DENIED = (
    "notification egress denied: destination is outside the governance "
    "scope in the public profile"
)


@dataclass
class ProviderConfig:
    enabled: bool = True
    timeout_seconds: float = 10.0
    retry_count: int = 3
    retry_delay_seconds: float = 1.0
    rate_limit_per_minute: int = 20
    extra: dict[str, Any] = field(default_factory=dict)


class NotificationProviderBase(NotificationProvider):
    def __init__(self, config: ProviderConfig):
        self.config = config
        self._message_count = 0
        self._window_start = 0.0
        self._last_error: str | None = None
        self._last_success_time: float | None = None
        self._latency_ms: float = 0.0

    @abstractmethod
    def get_name(self) -> str:
        ...

    @abstractmethod
    async def send(self, message: NotificationMessage) -> bool:
        ...

    @abstractmethod
    async def health_check(self) -> ProviderHealthStatus:
        ...

    def egress_allowed(self, url: str, method: str = "POST") -> bool:
        """Fail closed unless the notification destination is explicitly in scope."""
        try:
            get_request_guard().check_url(url, method)
            return True
        except (OutOfScopeError, EgressBlocked):
            self._last_error = NOTIFICATION_EGRESS_DENIED
            logger.warning("%s (method=%s)", NOTIFICATION_EGRESS_DENIED, method)
            return False

    def guarded_request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Send a notification request through the scope/egress guarded client."""
        get_request_guard().check_url(url, method)
        with guarded_httpx_client(
            timeout=self.config.timeout_seconds, follow_redirects=False
        ) as client:
            return client.request(method, url, **kwargs)

    def guarded_async_client(self) -> httpx.AsyncClient:
        """Async guarded client for providers with async delivery methods."""
        return guarded_httpx_async_client(timeout=self.config.timeout_seconds)

    async def send_batch(self, messages: list[NotificationMessage]) -> list[bool]:
        results = []
        for message in messages:
            result = await self.send(message)
            results.append(result)
        return results

    def get_status(self) -> dict[str, Any]:
        return {
            "provider": self.get_name(),
            "enabled": self.config.enabled,
            "message_count": self._message_count,
            "last_error": self._last_error,
            "last_success_time": self._last_success_time,
            "latency_ms": round(self._latency_ms, 2),
        }
