from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional
from framework.state_manager.models import utcnow

logger = logging.getLogger(__name__)

@dataclass
class RuntimeSnapshot:
    timestamp: str
    data: Dict[str, Any]
    version: int

class SnapshotManager:
    def __init__(self, cache):
        self.cache = cache
        self._current_version = 0
        self._last_snapshot: Optional[RuntimeSnapshot] = None

    def create_snapshot(self, data: Dict[str, Any]) -> RuntimeSnapshot:
        """Creates a versioned snapshot of the runtime state."""
        self._current_version += 1
        snapshot = RuntimeSnapshot(
            timestamp=utcnow(),
            data=data,
            version=self._current_version
        )
        self._last_snapshot = snapshot
        
        # Store in cache for API access
        self.cache.set("latest_runtime_snapshot", snapshot, ttl=300.0)
        logger.debug("SnapshotManager: created snapshot version %d", self._current_version)
        return snapshot

    def get_latest(self) -> Optional[RuntimeSnapshot]:
        """Returns the most recent snapshot."""
        return self._last_snapshot or self.cache.get("latest_runtime_snapshot")

    def get_version(self) -> int:
        return self._current_version
