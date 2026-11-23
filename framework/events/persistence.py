from __future__ import annotations

import logging
from typing import List, Any
from framework.state_manager.manager import StateManager, Role
from framework.events.models import RuntimeEvent

logger = logging.getLogger(__name__)

class EventStore:
    def __init__(self, state_manager: StateManager):
        self.state = state_manager
        self._events_file = "runtime_events.json"

    def save_event(self, event: RuntimeEvent) -> None:
        """Persist a single event to the state manager."""
        try:
            try:
                raw_history = self.state.read(self._events_file)
            except Exception:
                raw_history = None
                
            history: list[Any] = raw_history if isinstance(raw_history, list) else []
            if isinstance(raw_history, dict) and "events" in raw_history:
                history = raw_history["events"]
                
            history.append(event.to_dict())
            
            # Keep only last 10000 events to avoid state bloat
            if len(history) > 10000:
                history = history[-10000:]
                
            self.state.write(self._events_file, {"events": history}, Role.ANALYST, 
                                reason=f"Event {event.event_type.value} persisted")
        except Exception as e:
            logger.error("EventStore: failed to save event %s: %s", event.event_id, e)


    def load_history(self) -> List[RuntimeEvent]:
        """Load event history from persistence."""
        try:
            data = self.state.read(self._events_file)
            if not data or "events" not in data:
                return []
            return [RuntimeEvent.from_dict(e_dict) for e_dict in data["events"]]
        except Exception:
            # Silence missing file errors on first startup
            return []

    def clear_history(self) -> None:
        """Clear the event history."""
        try:
            self.state.write(self._events_file, {"events": []}, Role.ANALYST, reason="Event history cleared")
        except Exception as e:
            logger.error("EventStore: failed to clear history: %s", e)
