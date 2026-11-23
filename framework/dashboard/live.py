from __future__ import annotations

import logging
from typing import Any, Dict
from framework.events.bus import EventBus
from framework.dashboard.snapshots import SnapshotManager
from framework.monitoring.runtime_monitor import RuntimeMonitor

logger = logging.getLogger(__name__)

class LiveRuntimeView:
    """
    Coordinates live state by combining the last snapshot 
    with real-time event deltas.
    """
    def __init__(self, event_bus: EventBus, snapshot_manager: SnapshotManager, monitor: RuntimeMonitor):
        self.event_bus = event_bus
        self.snapshot_manager = snapshot_manager
        self.monitor = monitor
        self._live_deltas: Dict[str, Any] = {}
        
        self._setup_subscriptions()

    def _setup_subscriptions(self) -> None:
        # Subscribe to events that change the "live" feel of the dashboard
        from framework.events.models import EventType
        
        def update_deltas(event):
            # Example: Track the last active target in the live view
            if event.target_id:
                self._live_deltas["last_active_target"] = event.target_id
            if event.event_type == EventType.ERROR_OCCURRED:
                self._live_deltas["last_error"] = event.payload
            
        self.event_bus.subscribe(EventType.TARGET_STARTED, update_deltas)
        self.event_bus.subscribe(EventType.ERROR_OCCURRED, update_deltas)

    def get_live_state(self) -> Dict[str, Any]:
        """Returns the latest snapshot merged with live deltas."""
        snapshot = self.snapshot_manager.get_latest()
        
        base_data = snapshot.data if snapshot else {}
        
        return {
            "snapshot_version": snapshot.version if snapshot else 0,
            "timestamp": snapshot.timestamp if snapshot else "",
            "state": base_data,
            "live_updates": self._live_deltas
        }

    def clear_deltas(self) -> None:
        self._live_deltas.clear()
