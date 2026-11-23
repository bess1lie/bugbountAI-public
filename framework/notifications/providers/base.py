from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

class NotificationProvider(ABC):
    """
    Abstract base class for all notification delivery channels.
    """

    @abstractmethod
    async def send(self, message: str, metadata: dict[str, Any] | None = None) -> bool:
        """
        Sends a notification message through the specific provider.
        Returns True if successful, False otherwise.
        """
        pass
