from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Callable, List
from framework.events.models import RuntimeEvent

logger = logging.getLogger(__name__)

@dataclass
class DeliveryAttempt:
    event_id: str
    callback_name: str
    attempt: int
    error: str
    timestamp: float

class DeliveryManager:
    def __init__(self, max_retries: int = 3, base_delay: float = 1.0):
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.dlq: List[DeliveryAttempt] = []

    async def deliver_with_retry(self, callback: Callable, event: RuntimeEvent) -> bool:
        """Deliver event with exponential backoff."""
        last_error = ""
        for attempt in range(1, self.max_retries + 1):
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(event)
                else:
                    callback(event)
                return True
            except Exception as e:
                last_error = str(e)
                delay = self.base_delay * (2 ** (attempt - 1))
                logger.warning("DeliveryManager: attempt %d failed for %s on event %s. Retrying in %.1fs... Error: %s", 
                               attempt, callback.__name__, event.event_id, delay, last_error)
                await asyncio.sleep(delay)
        
        # All retries failed, move to DLQ
        logger.error("DeliveryManager: event %s failed all retries for callback %s. Moving to DLQ. Final error: %s", 
                     event.event_id, callback.__name__, last_error)
        self.dlq.append(DeliveryAttempt(
            event_id=event.event_id,
            callback_name=callback.__name__,
            attempt=self.max_retries,
            error=last_error,
            timestamp=asyncio.get_event_loop().time()
        ))
        return False

    def get_dlq(self) -> List[DeliveryAttempt]:
        return self.dlq

    def clear_dlq(self) -> None:
        self.dlq.clear()
