from __future__ import annotations

import logging
from typing import Any, Dict, Optional, List
from framework.events.bus import EventBus
from framework.state_manager.models import utcnow
from framework.events.models import RuntimeEvent, EventType
from framework.health.runtime_health import HealthMonitor, HealthState
from framework.metrics.collector import MetricsCollector
from framework.notifications.service import NotificationManager

logger = logging.getLogger(__name__)

class RuntimeMonitor:
    def __init__(self, 
                 event_bus: EventBus, 
                 health_monitor: HealthMonitor, 
                 metrics: MetricsCollector,
                 notification_manager: Optional[NotificationManager] = None):
        self.event_bus = event_bus
        self.health = health_monitor
        self.metrics = metrics
        self.notifications = notification_manager
        self._snapshots: List[Dict[str, Any]] = []
        
        self._setup_subscriptions()

    def _setup_subscriptions(self) -> None:
        # Subscribe to all events to track system activity
        # In a real system, we'd filter these.
        all_event_types = list(EventType)
        for et in all_event_types:
            self.event_bus.subscribe(et, self.handle_event)

    async def handle_event(self, event: RuntimeEvent) -> None:
        """Main event processing loop for monitoring."""
        # 1. Update Basic Metrics
        self.metrics.record("events_total", 1.0)
        self.metrics.record(f"events_{event.event_type.value}", 1.0)
        
        # 2. Component-specific health tracking
        if event.event_type == EventType.ERROR_OCCURRED:
            comp = event.payload.get("component", "unknown")
            self.health.update_state(comp, HealthState.FAILED, event.payload.get("message", "Unknown error"))
            self.metrics.record("errors_total", 1.0)
            
            # Alerting: High failure rate check
            if self.metrics.get_average("errors_total", window_seconds=60) > 10:
                self._trigger_alert("High system failure rate detected", event)

        elif event.event_type == EventType.RECOVERY_STARTED:
            comp = event.payload.get("component", "unknown")
            self.health.update_state(comp, HealthState.DEGRADED, "Recovery in progress")
            
        elif event.event_type == EventType.RECOVERY_FINISHED:
            comp = event.payload.get("component", "unknown")
            self.health.update_state(comp, HealthState.HEALTHY, "Recovered successfully")

        # 3. Operational metrics
        if event.event_type == EventType.TARGET_QUEUED:
            self.metrics.record("targets_queued", 1.0)
        elif event.event_type == EventType.TARGET_FINISHED:
            self.metrics.record("targets_completed", 1.0)
        elif event.event_type == EventType.FINDING_VALIDATED:
            self.metrics.record("findings_validated", 1.0)

    def _trigger_alert(self, message: str, event: RuntimeEvent) -> None:
        logger.warning("RuntimeMonitor ALERT: %s", message)
        if self.notifications:
            from framework.notifications.models import NotificationMessage, Severity, NotificationEvent
            self.notifications.notify(NotificationMessage(
                event=NotificationEvent.SYSTEM_ALERT,
                title="⚠️ Runtime Alert",
                message=message,
                severity=Severity.HIGH,
                metadata={"correlation_id": event.correlation_id}
            ))

    def take_snapshot(self) -> Dict[str, Any]:
        snapshot = {
            "timestamp": utcnow() if 'utcnow' in globals() else "",
            "overall_health": self.health.get_overall_health().value,
            "component_health": {n: c.to_dict() for n, c in self.health._health_registry.items()},
            "metrics": self.metrics.get_all_metrics()
        }
        self._snapshots.append(snapshot)
        if len(self._snapshots) > 100:
            self._snapshots.pop(0)
        return snapshot
