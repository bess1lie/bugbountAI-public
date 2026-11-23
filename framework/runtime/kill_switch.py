from __future__ import annotations

import logging
from datetime import datetime
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType
from framework.notifications.service import NotificationManager

logger = logging.getLogger(__name__)

class KillSwitch:
    """
    Emergency halt mechanism for the operational runtime.
    Listens for SYSTEM_HALT events and orchestrates a safe shutdown.
    """
    def __init__(
        self, 
        event_bus: EventBus, 
        notification_manager: NotificationManager
    ) -> None:
        self.event_bus = event_bus
        self.notification_manager = notification_manager
        self._halted = False
        
        # Subscribe to the halt event
        self.event_bus.subscribe(EventType.SYSTEM_HALT, self._handle_halt)

    async def trigger(self, reason: str = "Manual emergency halt") -> None:
        """Manually trigger the kill switch."""
        logger.warning("KillSwitch: manual trigger initiated. Reason: %s", reason)
        
        event = RuntimeEvent(
            event_type=EventType.SYSTEM_HALT,
            payload={"reason": reason, "timestamp": datetime.utcnow().isoformat()},
            priority=10  # High priority for halt events
        )
        await self.event_bus.publish(event)

    async def _handle_halt(self, event: RuntimeEvent | dict) -> None:
        """Internal handler for the SYSTEM_HALT event."""
        if self._halted:
            return
    
        self._halted = True
        if isinstance(event, RuntimeEvent):
            reason = event.payload.get("reason", "Unknown reason")
        elif isinstance(event, dict):
            reason = event.get("reason", "Unknown reason")
        else:
            reason = "Unknown reason"
        logger.critical("KillSwitch: SYSTEM_HALT received! Reason: %s", reason)

        
        # Notify the operator
        await self.notification_manager.send_notification(
            level="CRITICAL",
            message=f"Runtime emergency halt triggered: {reason}"
        )
        
        # Publish a shutdown request that the Orchestrator should handle
        shutdown_event = RuntimeEvent(
            event_type=EventType.SHUTDOWN_REQUEST,
            payload={"reason": reason},
            priority=10
        )
        await self.event_bus.publish(shutdown_event)

    @property
    def is_halted(self) -> bool:
        return self._halted
