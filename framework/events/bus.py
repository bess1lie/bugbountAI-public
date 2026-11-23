from __future__ import annotations

import asyncio
import inspect
import logging
import threading
from typing import Any, Callable, Dict, List, Set, Optional
from collections import defaultdict
from framework.events.models import RuntimeEvent, EventType
from framework.events.persistence import EventStore
from framework.events.delivery import DeliveryManager
from framework.state_manager.manager import StateManager

logger = logging.getLogger(__name__)

class EventBus:
    _instance: Optional[EventBus] = None

    def __init__(self, state_manager: Optional[StateManager] = None):
        if EventBus._instance is not None:
            raise RuntimeError("Use EventBus.get_instance()")
        
        self.state_manager = state_manager
        self.store = EventStore(state_manager) if state_manager else None
        self.delivery = DeliveryManager()
        
        # event_type -> list of callbacks
        self._subscribers: Dict[EventType, List[Callable]] = defaultdict(list)
        self._processed_events: Set[str] = set()
        self._history: List[RuntimeEvent] = []
        
        if self.store:
            self._history = self.store.load_history()
            # Populate processed set from history to avoid duplicates on restart
            self._processed_events = {e.event_id for e in self._history}
            
        self._lock = threading.Lock()

    @classmethod
    def initialize(cls, state_manager: StateManager) -> EventBus:
        if cls._instance is None:
            cls._instance = cls(state_manager)
        return cls._instance

    @classmethod
    def get_instance(cls) -> EventBus:
        if cls._instance is None:
            # Warning: this will not have persistence if not initialized
            logger.warning("EventBus: get_instance() called before initialize(). Persistence will be disabled.")
            cls._instance = cls(None)
        return cls._instance

    def subscribe(self, event_type: EventType, callback: Callable[[RuntimeEvent], Any]) -> None:
        if callback not in self._subscribers[event_type]:
            self._subscribers[event_type].append(callback)

    def unsubscribe(self, event_type: EventType, callback: Callable[[RuntimeEvent], Any]) -> None:
        if callback in self._subscribers[event_type]:
            self._subscribers[event_type].remove(callback)

    async def publish(self, event: RuntimeEvent, sync: bool = False) -> None:
        import traceback
        logger.info("[EventBus] publish called for event %s\nStack:\n%s", event.event_type, "".join(traceback.format_stack(limit=8)))
        if event.event_id in self._processed_events:
            return
        
        with self._lock:
            self._processed_events.add(event.event_id)
            self._history.append(event)
            if self.store:
                self.store.save_event(event)

        subscribers = self._subscribers.get(event.event_type, [])
        if not subscribers:
            return

        tasks = []
        for callback in subscribers:
            if sync:
                try:
                    if inspect.iscoroutinefunction(callback):
                        await callback(event)
                    else:
                        callback(event)
                except Exception as e:
                    logger.error("EventBus: sync callback %s failed: %s", callback.__name__, e)
            else:
                tasks.append(self._safe_deliver(callback, event))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _safe_deliver(self, callback: Callable, event: RuntimeEvent) -> None:
        """Deliver with retries via DeliveryManager."""
        success = await self.delivery.deliver_with_retry(callback, event)
        if not success:
            # Log as a system error event to allow monitoring of DLQ
            logger.error("EventBus: delivery failed for event %s to callback %s", event.event_id, callback.__name__)

    def get_history(self, event_type: Optional[EventType] = None) -> List[RuntimeEvent]:
        if event_type:
            return [e for e in self._history if e.event_type == event_type]
        return self._history

    async def replay(self, start_timestamp: str, end_timestamp: Optional[str] = None) -> None:
        events_to_replay = [
            e for e in self._history 
            if e.timestamp >= start_timestamp and (end_timestamp is None or e.timestamp <= end_timestamp)
        ]
        for event in events_to_replay:
            self._processed_events.discard(event.event_id)
            await self.publish(event)

    async def wait_for(self, event_type: EventType, timeout: float = 10.0) -> Optional[RuntimeEvent]:
        future = asyncio.get_event_loop().create_future()
        async def callback(event: RuntimeEvent):
            if not future.done():
                future.set_result(event)
        self.subscribe(event_type, callback)
        try:
            return await asyncio.wait_for(future, timeout)
        finally:
            self.unsubscribe(event_type, callback)
