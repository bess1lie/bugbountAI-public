from __future__ import annotations

import logging
from typing import Any
from framework.state_manager.manager import StateManager
from framework.events.bus import EventBus
from framework.notifications.service import NotificationManager
from framework.notifications.config import NotificationConfig
from framework.health.runtime_health import HealthMonitor
from framework.monitoring.runtime_monitor import RuntimeMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.dashboard.api import DashboardAPI
from framework.target_manager.manager import TargetManager
from framework.runtime.context import RuntimeContext
from framework.runtime.lock import RuntimeLock
from framework.runtime.kill_switch import KillSwitch
from framework.runtime.checkpoint import CheckpointManager
from framework.runtime.supervisor import RuntimeSupervisor

logger = logging.getLogger(__name__)

class RuntimeBootstrap:
    """Handles the sequential instantiation and wiring of runtime services."""
    
    @staticmethod
    def bootstrap(
        state_manager: StateManager,
        notification_config: NotificationConfig,
        target_manager: TargetManager,
        pipeline: Any = None,
        planner: Any = None,
        scheduler: Any = None
    ) -> RuntimeContext:
        logger.info("RuntimeBootstrap: initializing operational services...")
        
        # 1. Event Bus (Foundational)
        event_bus = EventBus.initialize(state_manager)
        
        # 2. Runtime Lock
        runtime_lock = RuntimeLock()
        
        # 3. Kill Switch
        # Note: NotificationManager needs to be created first
        notification_manager = NotificationManager(notification_config)
        logger.info("[Notification] Bootstrap: created manager id=%s", id(notification_manager))
        kill_switch = KillSwitch(event_bus, notification_manager)
        
        # 4. Checkpoint Manager
        checkpoint_manager = CheckpointManager(state_manager, runtime_lock)
        
        # 5. Supervisor
        health_monitor = HealthMonitor(state_manager)
        health_monitor.load()
        supervisor = RuntimeSupervisor(
            event_bus=event_bus,
            health_monitor=health_monitor,
            kill_switch=kill_switch,
            notification_manager=notification_manager
        )
        
        # 6. Telemetry & Metrics
        telemetry_service = TelemetryService(state_manager)
        metrics_collector = MetricsCollector()
        
        # 7. Runtime Monitoring
        runtime_monitor = RuntimeMonitor(
            event_bus=event_bus,
            health_monitor=health_monitor,
            metrics=metrics_collector,
            notification_manager=notification_manager
        )
        
        # 8. Dashboard API
        dashboard_api = DashboardAPI(
            event_bus=event_bus,
            health_monitor=health_monitor,
            metrics_collector=metrics_collector,
            telemetry_service=telemetry_service,
            target_manager=target_manager,
            pipeline_orchestrator=pipeline
        )
        
        logger.info("RuntimeBootstrap: all services wired successfully")
        
        return RuntimeContext(
            state_manager=state_manager,
            event_bus=event_bus,
            notification_manager=notification_manager,
            health_monitor=health_monitor,
            runtime_monitor=runtime_monitor,
            metrics_collector=metrics_collector,
            telemetry_service=telemetry_service,
            dashboard_api=dashboard_api,
            target_manager=target_manager,
            runtime_lock=runtime_lock,
            kill_switch=kill_switch,
            checkpoint_manager=checkpoint_manager,
            supervisor=supervisor,
            pipeline=pipeline,
            planner=planner,
            scheduler=scheduler
        )
