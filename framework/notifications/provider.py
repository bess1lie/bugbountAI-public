from __future__ import annotations

import logging
from abc import ABC, abstractmethod

from framework.notifications.models import NotificationMessage, ProviderHealthStatus

logger = logging.getLogger(__name__)


class NotificationProvider(ABC):
    @abstractmethod
    async def send(self, message: NotificationMessage) -> bool:
        pass

    @abstractmethod
    async def health_check(self) -> ProviderHealthStatus:
        pass

    @abstractmethod
    def get_name(self) -> str:
        pass

    async def send_batch(self, messages: list[NotificationMessage]) -> list[bool]:
        results = []
        for message in messages:
            result = await self.send(message)
            results.append(result)
        return results
