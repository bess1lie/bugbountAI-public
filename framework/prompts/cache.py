from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from framework.prompts.models import PromptRenderResult

logger = logging.getLogger(__name__)


@dataclass
class CacheEntry:
    result: PromptRenderResult
    created_at: float
    access_count: int = 0
    last_accessed: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "result": self.result.to_dict(),
            "created_at": self.created_at,
            "access_count": self.access_count,
            "last_accessed": self.last_accessed,
        }


class PromptCache:
    _instance: PromptCache | None = None
    _lock = threading.Lock()

    def __init__(self, max_size: int = 1000, ttl_seconds: float = 3600.0):
        self._cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self._max_size = max_size
        self._ttl_seconds = ttl_seconds
        self._hits: int = 0
        self._misses: int = 0
        self._evictions: int = 0
        self._mutex = threading.Lock()
        PromptCache._instance = self

    @classmethod
    def get_instance(cls) -> PromptCache:
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        with cls._lock:
            cls._instance = None

    def _make_key(self, prompt_id: str, variables: dict[str, Any]) -> str:
        variable_str = json.dumps(variables, sort_keys=True, ensure_ascii=False)
        raw = f"{prompt_id}|{variable_str}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def get(self, prompt_id: str, variables: dict[str, Any]) -> PromptRenderResult | None:
        key = self._make_key(prompt_id, variables)
        with self._mutex:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None

            now = time.monotonic()
            if now - entry.created_at > self._ttl_seconds:
                del self._cache[key]
                self._misses += 1
                return None

            entry.access_count += 1
            entry.last_accessed = now
            self._cache.move_to_end(key)
            self._hits += 1

            result = entry.result
            from dataclasses import replace
            cached_result = replace(result, cached=True)
            return cached_result

    def put(self, prompt_id: str, variables: dict[str, Any], result: PromptRenderResult) -> None:
        key = self._make_key(prompt_id, variables)
        now = time.monotonic()
        entry = CacheEntry(
            result=result,
            created_at=now,
            access_count=1,
            last_accessed=now,
        )
        with self._mutex:
            if key in self._cache:
                self._cache.move_to_end(key)
            self._cache[key] = entry

            while len(self._cache) > self._max_size:
                self._cache.popitem(last=False)
                self._evictions += 1

    def invalidate(self, prompt_id: str) -> int:
        count = 0
        with self._mutex:
            keys_to_delete = []
            for k, entry in self._cache.items():
                if entry.result.prompt_id == prompt_id or entry.result.prompt_id.startswith(f"{prompt_id}:"):
                    keys_to_delete.append(k)
            for k in keys_to_delete:
                del self._cache[k]
                count += 1
        return count

    def clear(self) -> None:
        with self._mutex:
            self._cache.clear()
            self._hits = 0
            self._misses = 0
            self._evictions = 0

    def stats(self) -> dict[str, Any]:
        with self._mutex:
            total = self._hits + self._misses
            hit_rate = (self._hits / total * 100) if total > 0 else 0.0
            return {
                "size": len(self._cache),
                "max_size": self._max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate_percent": round(hit_rate, 2),
                "evictions": self._evictions,
                "ttl_seconds": self._ttl_seconds,
            }

    def cleanup_expired(self) -> int:
        now = time.monotonic()
        removed = 0
        with self._mutex:
            expired_keys = [
                k for k, v in self._cache.items()
                if now - v.created_at > self._ttl_seconds
            ]
            for k in expired_keys:
                del self._cache[k]
                removed += 1
        return removed
