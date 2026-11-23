from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Callable
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent

logger = logging.getLogger(__name__)

class DashboardStream:
    def __init__(self, event_bus: EventBus):
        self.event_bus = event_bus
        self._active_streams: Dict[str, List[Callable]] = {}
        self._lock = asyncio.Lock()

    async def create_stream(self, stream_id: str, callback: Callable[[RuntimeEvent], Any]) -> None:
        """Registers a callback to receive real-time events for a specific stream."""
        async with self._lock:
            if stream_id not in self._active_streams:
                self._active_streams[stream_id] = []
            self._active_streams[stream_id].append(callback)
            logger.info("DashboardStream: created stream %s", stream_id)

    async def close_stream(self, stream_id: str, callback: Callable) -> None:
        async with self._lock:
            if stream_id in self._active_streams:
                if callback in self._active_streams[stream_id]:
                    self._active_streams[stream_id].remove(callback)
                if not self._active_streams[stream_id]:
                    del self._active_streams[stream_id]

    async def publish_to_streams(self, event: RuntimeEvent) -> None:
        """
        Pushes an event to all relevant streams.
        This method should be called by the EventBus subscriber.
        """
        # Determine which streams should receive this event
        # Example: a target event goes to a specific target stream and a global stream
        relevant_streams = ["global"]
        if event.target_id:
            relevant_streams.append(f"target_{event.target_id}")
        if event.finding_id:
            relevant_streams.append(f"finding_{event.finding_id}")
            
        for sid in relevant_streams:
            if sid in self._active_streams:
                for callback in self._active_streams[sid]:
                    try:
                        if asyncio.iscoroutinefunction(callback):
                            await callback(event)
                        else:
                            callback(event)
                    except Exception as e:
                        logger.error("DashboardStream: delivery failed for stream %s: %s", sid, e)

    def get_active_streams(self) -> List[str]:
        return list(self._active_streams.keys())
