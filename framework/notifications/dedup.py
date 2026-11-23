from __future__ import annotations

import hashlib
import logging
import time
from typing import Any

from framework.notifications.models import NotificationMessage

logger = logging.getLogger(__name__)


class NotificationDeduplicator:
    def __init__(self, window_seconds: int = 300):
        self._window_seconds = window_seconds
        self._sent_messages: dict[str, float] = {}
        self._cleanup_interval = 60
        self._last_cleanup = time.time()

    def should_send(self, message: NotificationMessage) -> bool:
        message_hash = self._compute_hash(message)
        current_time = time.time()

        self._cleanup_old_entries(current_time)

        if message_hash in self._sent_messages:
            last_sent = self._sent_messages[message_hash]
            if current_time - last_sent < self._window_seconds:
                logger.debug("Duplicate message detected, skipping: %s", message_hash[:16])
                return False

        self._sent_messages[message_hash] = current_time
        return True

    def _compute_hash(self, message: NotificationMessage) -> str:
        key_parts = [
            message.event.value,
            message.severity.value,
            message.title,
            message.message,
        ]

        if "target" in message.metadata:
            key_parts.append(str(message.metadata["target"]))
        if "endpoint" in message.metadata:
            key_parts.append(str(message.metadata["endpoint"]))
        if "finding_type" in message.metadata:
            key_parts.append(str(message.metadata["finding_type"]))

        key_string = "|".join(key_parts)
        return hashlib.sha256(key_string.encode()).hexdigest()

    def _cleanup_old_entries(self, current_time: float) -> None:
        if current_time - self._last_cleanup < self._cleanup_interval:
            return

        expired_keys = [
            k for k, v in self._sent_messages.items()
            if current_time - v >= self._window_seconds
        ]

        for key in expired_keys:
            del self._sent_messages[key]

        self._last_cleanup = current_time

    def get_stats(self) -> dict[str, Any]:
        return {
            "tracked_messages": len(self._sent_messages),
            "window_seconds": self._window_seconds,
        }

    def clear(self) -> None:
        self._sent_messages.clear()
        self._last_cleanup = time.time()
