import asyncio
from framework.events.models import RuntimeEvent, EventType
from framework.events.bus import EventBus
from framework.notifications.service import NotificationManager
from framework.notifications.config import NotificationConfig
from framework.notifications.provider import NotificationProvider

class MockProvider(NotificationProvider):
    def __init__(self, name="mock"):
        self.name = name
        self.sent = []
    def get_name(self): return self.name
    async def send(self, message):
        self.sent.append(message)
        return True
    async def health_check(self):
        return {"status": "healthy"}

def test_notification_event_flow():
    # Setup
    EventBus._instance = None
    bus = EventBus.get_instance()
    config = NotificationConfig(enabled=True)
    manager = NotificationManager(config)
    provider = MockProvider()
    manager.add_provider(provider)
    manager.start()
    
    # Publish event
    event = RuntimeEvent(
        event_type=EventType.TARGET_QUEUED,
        payload={"url": "example.com"},
        target_id="t1"
    )
    
    # Use asyncio.run for the publish
    asyncio.run(bus.publish(event))
    
    # Give the queue a moment to process
    import time
    time.sleep(0.2)
    
    # Check if provider received the message
    assert len(provider.sent) == 1
    assert "Цель в очереди" in provider.sent[0].title
    assert "t1" in provider.sent[0].message

def test_notification_filtering():
    EventBus._instance = None
    bus = EventBus.get_instance()
    config = NotificationConfig(enabled=True)
    manager = NotificationManager(config)
    provider = MockProvider()
    manager.add_provider(provider)
    manager.start()
    
    # Add a filter to block target "t_blocked"
    def block_t_blocked(event):
        return event.target_id != "t_blocked"
    
    manager._filter_engine.add_filter("block_t_blocked", block_t_blocked)
    
    # Event for allowed target
    event1 = RuntimeEvent(EventType.TARGET_QUEUED, {}, target_id="t_allowed")
    # Event for blocked target
    event2 = RuntimeEvent(EventType.TARGET_QUEUED, {}, target_id="t_blocked")
    
    asyncio.run(bus.publish(event1))
    asyncio.run(bus.publish(event2))
    
    import time
    time.sleep(0.2)
    
    assert len(provider.sent) == 1
    assert provider.sent[0].metadata["target_id"] == "t_allowed"

def test_multiple_subscribers():
    EventBus._instance = None
    bus = EventBus.get_instance()
    config = NotificationConfig(enabled=True)
    manager = NotificationManager(config)
    provider = MockProvider()
    manager.add_provider(provider)
    manager.start()
    
    # Manually add another subscriber to the same event
    def custom_callback(event):
        print(f"Custom subscriber caught: {event.event_id}")
        
    bus.subscribe(EventType.TARGET_QUEUED, custom_callback)
    
    event = RuntimeEvent(EventType.TARGET_QUEUED, {}, target_id="t1")
    asyncio.run(bus.publish(event))
    
    import time
    time.sleep(0.2)
    
    # Provider should still receive it
    assert len(provider.sent) == 1
