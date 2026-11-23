from __future__ import annotations

import time
import logging
from typing import Any, Dict, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class CacheEntry:
    value: Any
    expiry: float

class DashboardCache:
    def __init__(self, default_ttl: float = 60.0):
        self._storage: Dict[str, CacheEntry] = {}
        self._default_ttl = default_ttl

    def set(self, key: str, value: Any, ttl: Optional[float] = None) -> None:
        ttl = ttl or self._default_ttl
        self._storage[key] = CacheEntry(
            value=value,
            expiry=time.time() + ttl
        )

    def get(self, key: str) -> Optional[Any]:
        entry = self._storage.get(key)
        if not entry:
            return None
        
        if time.time() > entry.expiry:
            del self._storage[key]
            return None
            
        return entry.value

    def invalidate(self, key: str) -> None:
        if key in self._storage:
            del self._storage[key]
            logger.debug("DashboardCache: invalidated key %s", key)

    def invalidate_pattern(self, pattern: str) -> None:
        keys_to_del = [k for k in self._storage.keys() if pattern in k]
        for k in keys_to_del:
            self.invalidate(k)
        if keys_to_del:
            logger.debug("DashboardCache: invalidated %d keys matching %s", len(keys_to_del), pattern)

    def clear(self) -> None:
        self._storage.clear()
