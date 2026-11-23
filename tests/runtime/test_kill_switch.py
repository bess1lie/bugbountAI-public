import asyncio
from unittest.mock import AsyncMock, MagicMock
from framework.runtime.kill_switch import KillSwitch
from framework.events.models import EventType



def run_async(coro):
    return asyncio.run(coro)

def test_kill_switch_trigger():
    async def _test():
        event_bus = MagicMock()
        event_bus.publish = AsyncMock()
        event_bus.subscribe = MagicMock()
        notification_manager = MagicMock()
        
        ks = KillSwitch(event_bus, notification_manager)
        
        await ks.trigger("Test reason")
        
        # Verify that publish was called with a RuntimeEvent of type SYSTEM_HALT
        args, _ = event_bus.publish.call_args
        assert args[0].event_type == EventType.SYSTEM_HALT
        assert args[0].payload["reason"] == "Test reason"


    run_async(_test())

def test_kill_switch_handle_halt():
    async def _test():
        event_bus = MagicMock()
        event_bus.publish = AsyncMock()
        notification_manager = MagicMock()
        notification_manager.send_notification = AsyncMock()
        
        ks = KillSwitch(event_bus, notification_manager)
        
        # Simulate receiving a SYSTEM_HALT event
        await ks._handle_halt({"reason": "Emergency!"})
        
        assert ks.is_halted is True
        notification_manager.send_notification.assert_called_once()
        # Verify that publish was called with a RuntimeEvent of type SHUTDOWN_REQUEST
        args, _ = event_bus.publish.call_args
        assert args[0].event_type == EventType.SHUTDOWN_REQUEST
        assert args[0].payload["reason"] == "Emergency!"


    run_async(_test())

def test_kill_switch_idempotency():
    async def _test():
        event_bus = MagicMock()
        event_bus.publish = AsyncMock()
        notification_manager = MagicMock()
        notification_manager.send_notification = AsyncMock()
        
        ks = KillSwitch(event_bus, notification_manager)
        
        await ks._handle_halt({"reason": "1"})
        await ks._handle_halt({"reason": "2"})
        
        # Should only notify and publish shutdown once
        assert notification_manager.send_notification.call_count == 1
        assert event_bus.publish.call_count == 1

    run_async(_test())
