from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable, Awaitable

logger = logging.getLogger(__name__)

class RetryPolicy:
    def __init__(self, max_attempts: int = 3, backoff_factor: float = 2.0):
        self.max_attempts = max_attempts
        self.backoff_factor = backoff_factor

    async def execute(self, func: Callable[..., Awaitable[Any]], *args, **kwargs) -> Any:
        last_exception: Exception | None = None
        for attempt in range(self.max_attempts):
            try:
                return await func(*args, **kwargs)
            except Exception as e:
                last_exception = e
                if attempt < self.max_attempts - 1:
                    sleep_time = self.backoff_factor ** attempt
                    logger.warning("AI Request failed (attempt %d/%d). Retrying in %.2fs... Error: %s", 
                                    attempt + 1, self.max_attempts, sleep_time, e)
                    await asyncio.sleep(sleep_time)
        
        if last_exception is None:
            raise RuntimeError("AI Request failed: no attempts were made")
        raise last_exception
