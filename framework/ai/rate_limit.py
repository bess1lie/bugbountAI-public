from __future__ import annotations

import asyncio
import time
from typing import Dict

class RateLimiter:
    def __init__(self, requests_per_minute: int = 60):
        self.rpm = requests_per_minute
        self.interval = 60.0 / requests_per_minute
        self._last_call: Dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def wait_if_needed(self, provider_id: str) -> None:
        async with self._lock:
            now = time.monotonic()
            last = self._last_call.get(provider_id, 0)
            diff = now - last
            if diff < self.interval:
                await asyncio.sleep(self.interval - diff)
            self._last_call[provider_id] = time.monotonic()
