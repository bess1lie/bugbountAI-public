from __future__ import annotations

import asyncio
import logging
from typing import Dict, Any
from contextlib import asynccontextmanager

logger = logging.getLogger(__name__)

class RuntimeLock:
    """
    Provides named asynchronous locks to guard critical runtime operations.
    Prevents race conditions during state updates, checkpoints, or configuration changes.
    """
    def __init__(self) -> None:
        self._locks: Dict[str, asyncio.Lock] = {}
        self._global_lock = asyncio.Lock()

    @asynccontextmanager
    async def lock(self, name: str = "global") -> Any:
        """
        Acquires a lock for the given name. 
        If name is "global" or None, uses the global runtime lock.
        """
        lock_name = name if name else "global"
        
        if lock_name == "global":
            lock = self._global_lock
        else:
            if lock_name not in self._locks:
                self._locks[lock_name] = asyncio.Lock()
            lock = self._locks[lock_name]

        logger.debug("RuntimeLock: attempting to acquire lock [%s]", lock_name)
        async with lock:
            logger.debug("RuntimeLock: acquired lock [%s]", lock_name)
            try:
                yield
            finally:
                logger.debug("RuntimeLock: released lock [%s]", lock_name)
