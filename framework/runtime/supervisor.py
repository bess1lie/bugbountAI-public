from __future__ import annotations

import logging
import asyncio
from typing import Optional
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType
from framework.health.runtime_health import HealthMonitor, HealthState
from framework.runtime.kill_switch import KillSwitch
from framework.notifications.service import NotificationManager

logger = logging.getLogger(__name__)

class RuntimeSupervisor:
    """
    Operational watchdog for the runtime.
    Monitors component health and handles core failures.
    """
    def __init__(
        self,
        event_bus: EventBus,
        health_monitor: HealthMonitor,
        kill_switch: KillSwitch,
        notification_manager: NotificationManager,
        check_interval: float = 30.0
    ) -> None:
        self.event_bus = event_bus
        self.health_monitor = health_monitor
        self.kill_switch = kill_switch
        self.notification_manager = notification_manager
        self.check_interval = check_interval
        self._monitor_task: Optional[asyncio.Task] = None
        
        # Subscribe to failures
        self.event_bus.subscribe(EventType.CORE_FAILURE, self._handle_core_failure)

    async def start(self) -> None:
        """Starts the health monitoring loop."""
        if self._monitor_task:
            return
        logger.info("RuntimeSupervisor: starting health monitoring loop...")
        self._monitor_task = asyncio.create_task(self._monitor_loop())

    async def stop(self) -> None:
        """Stops the monitoring loop."""
        if self._monitor_task:
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass
            self._monitor_task = None
            logger.info("RuntimeSupervisor: monitoring loop stopped")

    async def _monitor_loop(self) -> None:
        """Periodically checks runtime health."""
        try:
            while True:
                await self._check_health()
                await asyncio.sleep(self.check_interval)
        except asyncio.CancelledError:
            pass

    async def _check_health(self) -> None:
        """Analyzes current health state and takes action if needed."""
        try:
            health_data = self.health_monitor.get_all_health()
            for component, health in health_data.items():
                if health.state == HealthState.FAILED:
                    logger.error("RuntimeSupervisor: component %s is in FAILED state!", component)
                    await self._handle_critical_failure(component, f"Critical health status (FAILED) detected: {health.details}")
        except Exception as e:
            logger.error("RuntimeSupervisor: error during health check: %s", e)

    async def _handle_core_failure(self, event: RuntimeEvent) -> None:
        """Handles reported core failures."""
        data = event.payload
        component = data.get("component", "Unknown")
        error = data.get("error", "Unknown error")
        logger.critical("RuntimeSupervisor: core failure reported by %s: %s", component, error)
        await self._handle_critical_failure(component, error)

    async def _handle_critical_failure(self, component: str, error: str) -> None:
        """Takes action on critical failure."""
        # 1. Notify operator
        await self.notification_manager.send_notification(
            level="CRITICAL",
            message=f"Critical failure in {component}: {error}. Initiating emergency halt."
        )
        
        # 2. Trigger Kill Switch
        await self.kill_switch.trigger(reason=f"Critical failure in {component}: {error}")

    async def report_failure(self, component: str, error: str) -> None:
        """Public API to report a failure to the supervisor."""
        await self.event_bus.publish(RuntimeEvent(event_type=EventType.CORE_FAILURE, payload={"component": component, "error": error}))
