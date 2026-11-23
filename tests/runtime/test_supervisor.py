import asyncio
from unittest.mock import AsyncMock, MagicMock
from framework.runtime.supervisor import RuntimeSupervisor
from framework.events.models import RuntimeEvent, EventType
from framework.health.runtime_health import HealthState, ComponentHealth

def run_async(coro):
    return asyncio.run(coro)

def test_supervisor_handle_core_failure():
    async def _test():
        event_bus = MagicMock()
        event_bus.publish = AsyncMock()
        health_monitor = MagicMock()
        kill_switch = MagicMock()
        kill_switch.trigger = AsyncMock()
        notification_manager = MagicMock()
        notification_manager.send_notification = AsyncMock()
        
        sup = RuntimeSupervisor(event_bus, health_monitor, kill_switch, notification_manager)
        
        await sup._handle_core_failure(RuntimeEvent(event_type=EventType.CORE_FAILURE, payload={"component": "Pipeline", "error": "Crash"}))
        
        notification_manager.send_notification.assert_called_once()
        kill_switch.trigger.assert_called_once_with(reason="Critical failure in Pipeline: Crash")

    run_async(_test())

def test_supervisor_health_check_triggers_halt():
    async def _test():
        event_bus = MagicMock()
        health_monitor = MagicMock()
        # Mock the health registry to return a FAILED component
        health_monitor.get_all_health.return_value = {
            "Pipeline": ComponentHealth(component_name="Pipeline", state=HealthState.FAILED, details="OOM")
        }
        kill_switch = MagicMock()
        kill_switch.trigger = AsyncMock()
        notification_manager = MagicMock()
        notification_manager.send_notification = AsyncMock()
        
        sup = RuntimeSupervisor(event_bus, health_monitor, kill_switch, notification_manager)
        
        await sup._check_health()
        
        notification_manager.send_notification.assert_called_once()
        kill_switch.trigger.assert_called_once_with(reason="Critical failure in Pipeline: Critical health status (FAILED) detected: OOM")

    run_async(_test())

def test_supervisor_report_failure():
    async def _test():
        event_bus = MagicMock()
        event_bus.publish = AsyncMock()
        health_monitor = MagicMock()
        kill_switch = MagicMock()
        notification_manager = MagicMock()
        
        sup = RuntimeSupervisor(event_bus, health_monitor, kill_switch, notification_manager)
        
        await sup.report_failure("Planner", "Timeout")
        
        event = event_bus.publish.call_args[0][0]
        assert event.event_type == EventType.CORE_FAILURE
        assert event.payload == {"component": "Planner", "error": "Timeout"}

    run_async(_test())
