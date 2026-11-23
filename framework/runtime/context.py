from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from framework.events.bus import EventBus
from framework.runtime.lock import RuntimeLock
from framework.runtime.kill_switch import KillSwitch
from framework.runtime.checkpoint import CheckpointManager
from framework.runtime.supervisor import RuntimeSupervisor
from framework.notifications.service import NotificationManager
from framework.health.runtime_health import HealthMonitor
from framework.monitoring.runtime_monitor import RuntimeMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.dashboard.api import DashboardAPI
from framework.target_manager.manager import TargetManager
from framework.state_manager.manager import StateManager

@dataclass
class RuntimeContext:
    """Single source of truth for all operational runtime services."""
    state_manager: StateManager
    event_bus: EventBus
    notification_manager: NotificationManager
    health_monitor: HealthMonitor
    runtime_monitor: RuntimeMonitor
    metrics_collector: MetricsCollector
    telemetry_service: TelemetryService
    dashboard_api: DashboardAPI
    target_manager: TargetManager
    runtime_lock: RuntimeLock
    kill_switch: KillSwitch
    checkpoint_manager: CheckpointManager
    supervisor: RuntimeSupervisor
    
    # Core components (provided during initialization)
    pipeline: Any = None
    planner: Any = None
    scheduler: Any = None
