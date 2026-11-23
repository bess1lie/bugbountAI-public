from __future__ import annotations

import logging
from typing import Any, Optional
from framework.runtime.context import RuntimeContext
from framework.runtime.bootstrap import RuntimeBootstrap
from framework.runtime.lifecycle import LifecycleManager
from framework.state_manager.manager import StateManager
from framework.notifications.config import NotificationConfig
from framework.target_manager.manager import TargetManager
from framework.dashboard.snapshots import SnapshotManager
from framework.dashboard.live import LiveRuntimeView
from framework.events.models import EventType, RuntimeEvent

logger = logging.getLogger(__name__)

class Orchestrator:
    """
    The single entry point for the Operational Runtime.
    Coordinates bootstrap, lifecycle, and service access.
    """
    def __init__(
        self,
        state_manager: StateManager,
        notification_config: NotificationConfig,
        target_manager: TargetManager,
        pipeline: Any = None,
        planner: Any = None,
        scheduler: Any = None
    ):
        self.state_manager = state_manager
        self.notification_config = notification_config
        self.target_manager = target_manager
        self.pipeline = pipeline
        self.planner = planner
        self.scheduler = scheduler
        
        logger.info("[Notification] Orchestrator: config id=%s", id(notification_config))
        
        self.lifecycle = LifecycleManager()
        self.context: Optional[RuntimeContext] = None
        self.snapshot_manager: Optional[SnapshotManager] = None
        self.live_view: Optional[LiveRuntimeView] = None

    async def start(self) -> RuntimeContext:
        """Starts the operational runtime and returns the context."""
        logger.info("Orchestrator: starting operational runtime...")
        
        # 1. Bootstrap services
        self.context = RuntimeBootstrap.bootstrap(
            state_manager=self.state_manager,
            notification_config=self.notification_config,
            target_manager=self.target_manager,
            pipeline=self.pipeline,
            planner=self.planner,
            scheduler=self.scheduler
        )
        
        # Start notification manager and send self-test
        self.context.notification_manager.start()
        await self.context.notification_manager.send_notification("INFO", "🚀 Application starting...")
        await self.context.notification_manager.send_notification("INFO", "🧪 Telegram self-test")
        
        # 2. Initialize Observability extensions
        from framework.dashboard.cache import DashboardCache
        cache = DashboardCache()
        self.snapshot_manager = SnapshotManager(cache)
        self.live_view = LiveRuntimeView(
            event_bus=self.context.event_bus,
            snapshot_manager=self.snapshot_manager,
            monitor=self.context.runtime_monitor
        )
        
        # 3. Register components with lifecycle manager
        self.lifecycle.register(self.context.notification_manager)
        self.lifecycle.register(self.context.supervisor)
        
        # 4. Subscribe to shutdown requests
        self.context.event_bus.subscribe(EventType.SHUTDOWN_REQUEST, self._handle_shutdown_request)
        
        # 5. Execute startup sequence
        await self.lifecycle.startup()
        
        logger.info("Orchestrator: runtime operational")
        return self.context

    async def _handle_shutdown_request(self, event: RuntimeEvent) -> None:
        """Handles requests to shut down the runtime."""
        reason = event.payload.get("reason", "No reason provided")
        logger.warning("Orchestrator: shutdown request received. Reason: %s", reason)
        await self.stop()

    async def stop(self) -> None:
        """Gracefully shuts down all operational services."""
        logger.info("Orchestrator: initiating graceful shutdown...")
        if self.context and self.context.notification_manager:
            await self.context.notification_manager.send_notification("INFO", "🛑 Application stopping...")
        await self.lifecycle.shutdown()
        logger.info("Orchestrator: shutdown complete")

    def get_context(self) -> RuntimeContext:
        if not self.context:
            raise RuntimeError("Orchestrator: cannot get context before start()")
        return self.context
