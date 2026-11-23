from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from framework.notifications.models import NotificationMessage

logger = logging.getLogger(__name__)


class Priority(IntEnum):
    CRITICAL = 3
    HIGH = 2
    NORMAL = 1
    LOW = 0


@dataclass
class QueuedMessage:
    message: NotificationMessage
    priority: int = Priority.NORMAL
    timestamp: float = field(default_factory=time.time)
    retry_count: int = 0
    max_retries: int = 3

    def __lt__(self, other: QueuedMessage) -> bool:
        if self.priority != other.priority:
            return self.priority > other.priority
        return self.timestamp < other.timestamp


class NotificationQueue:
    def __init__(
        self,
        max_size: int = 1000,
        worker_interval: float = 0.1,
        rate_limit_per_second: float = 0.0,
    ):
        self._max_size = max_size
        self._worker_interval = worker_interval
        self._rate_limit_per_second = rate_limit_per_second
        self._queues: dict[int, deque[QueuedMessage]] = {
            Priority.CRITICAL: deque(),
            Priority.HIGH: deque(),
            Priority.NORMAL: deque(),
            Priority.LOW: deque(),
        }
        self._worker_thread: threading.Thread | None = None
        self._running = False
        self._lock = threading.Lock()
        self._processed_count = 0
        self._failed_count = 0
        self._dropped_count = 0
        self._last_delivery_time: float = 0.0
        self._rate_limited_count = 0

    def start(self, processor: Any) -> None:
        if self._running:
            return

        self._running = True
        self._processor = processor
        self._worker_thread = threading.Thread(target=self._worker_loop, daemon=True)
        self._worker_thread.start()
        logger.info("Notification queue started with priority levels: %s", [p.name for p in Priority])

    def stop(self) -> None:
        if not self._running:
            return

        self._running = False
        if self._worker_thread:
            self._worker_thread.join(timeout=5.0)
        logger.info("Notification queue stopped")

    def submit(self, message: NotificationMessage, priority: int = Priority.NORMAL) -> bool:
        import traceback
        logger.info("[NotificationQueue] submit called for %s\nStack:\n%s", message.title, "".join(traceback.format_stack(limit=8)))
        if priority not in self._queues:
            priority = Priority.NORMAL
        
        with self._lock:
            total_size = sum(len(q) for q in self._queues.values())
            if total_size >= self._max_size:
                self._dropped_count += 1
                return False
        
            logger.info("[Notification] QUEUE ENQUEUE: %s", message.title)
            queued = QueuedMessage(message=message, priority=priority)
            self._queues[priority].append(queued)
            return True


    def submit_critical(self, message: NotificationMessage) -> bool:
        return self.submit(message, priority=Priority.CRITICAL)

    def submit_high(self, message: NotificationMessage) -> bool:
        return self.submit(message, priority=Priority.HIGH)

    def submit_normal(self, message: NotificationMessage) -> bool:
        return self.submit(message, priority=Priority.NORMAL)

    def submit_low(self, message: NotificationMessage) -> bool:
        return self.submit(message, priority=Priority.LOW)

    def _worker_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def process():
            while self._running:
                try:
                    message = self._get_next_message()
                    if message:
                        if self._is_rate_limited():
                            self._rate_limited_count += 1
                            await asyncio.sleep(self._worker_interval)
                            with self._lock:
                                self._queues[message.priority].appendleft(message)
                            continue

                        logger.info("[Notification] QUEUE PROCESS: %s", message.message.title)
                        success = await self._processor(message.message)
                        if success:
                            self._processed_count += 1
                            self._last_delivery_time = time.time()
                        else:
                            self._handle_failure(message)
                    else:
                        await asyncio.sleep(self._worker_interval)
                except Exception as e:
                    logger.error("Queue worker error: %s", e)
                    await asyncio.sleep(self._worker_interval)

        try:
            loop.run_until_complete(process())
        finally:
            loop.close()

    def _get_next_message(self) -> QueuedMessage | None:
        with self._lock:
            for priority in sorted(self._queues.keys(), reverse=True):
                q = self._queues[priority]
                if q:
                    return q.popleft()
            return None

    def _handle_failure(self, message: QueuedMessage) -> None:
        message.retry_count += 1
        if message.retry_count < message.max_retries:
            backoff = 2 ** (message.retry_count - 1)
            logger.warning(
                "Message failed, requeueing (attempt %d/%d, backoff %ds)",
                message.retry_count,
                message.max_retries,
                backoff,
            )
            with self._lock:
                self._queues[message.priority].append(message)
        else:
            logger.error("Message failed after %d attempts, dropping", message.max_retries)
            self._failed_count += 1

    def _is_rate_limited(self) -> bool:
        if self._rate_limit_per_second <= 0:
            return False
        if self._last_delivery_time == 0:
            return False
        elapsed = time.time() - self._last_delivery_time
        return elapsed < (1.0 / self._rate_limit_per_second)

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "queue_size": sum(len(q) for q in self._queues.values()),
                "queues": {
                    p.name: len(self._queues[p])
                    for p in sorted(Priority, reverse=True)
                },
                "max_size": self._max_size,
                "processed": self._processed_count,
                "failed": self._failed_count,
                "dropped": self._dropped_count,
                "rate_limited": self._rate_limited_count,
                "running": self._running,
            }

    def clear(self) -> None:
        with self._lock:
            for q in self._queues.values():
                q.clear()
            self._processed_count = 0
            self._failed_count = 0
            self._dropped_count = 0
            self._rate_limited_count = 0
