from __future__ import annotations

import logging
import asyncio
from enum import Enum, auto
from typing import List, Any

logger = logging.getLogger(__name__)

class LifecycleState(Enum):
    STOPPED = auto()
    STARTING = auto()
    RUNNING = auto()
    STOPPING = auto()
    FAILED = auto()

class LifecycleManager:
    def __init__(self):
        self._components: List[Any] = []
        self._state = LifecycleState.STOPPED

    def register(self, component: Any) -> None:
        self._components.append(component)

    async def startup(self) -> None:
        self._state = LifecycleState.STARTING
        logger.info("LifecycleManager: starting runtime components...")
        for comp in self._components:
            try:
                start_method = getattr(comp, "start", None)
                if start_method:
                    if asyncio.iscoroutinefunction(start_method):
                        await start_method()
                    else:
                        start_method()
            except Exception as e:
                logger.error("LifecycleManager: failed to start component %s: %s", comp, e)
                self._state = LifecycleState.FAILED
                raise
        self._state = LifecycleState.RUNNING
        logger.info("LifecycleManager: runtime fully operational")

    async def shutdown(self) -> None:
        self._state = LifecycleState.STOPPING
        logger.info("LifecycleManager: stopping runtime components...")
        for comp in reversed(self._components):
            try:
                stop_method = getattr(comp, "stop", None)
                if stop_method:
                    if asyncio.iscoroutinefunction(stop_method):
                        await stop_method()
                    else:
                        stop_method()
            except Exception as e:
                logger.error("LifecycleManager: failed to stop component %s: %s", comp, e)
        self._state = LifecycleState.STOPPED
        logger.info("LifecycleManager: runtime shutdown complete")

    @property
    def state(self) -> LifecycleState:
        return self._state
