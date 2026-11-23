import asyncio
from framework.events.models import RuntimeEvent, EventType
from framework.events.bus import EventBus

class MockStateManager:
    def __init__(self):
        self.storage = {}
    def read(self, filename):
        return self.storage.get(filename, [])
    def write(self, filename, data, role=None, reason=None):
        self.storage[filename] = data

def run_async(coro):
    return asyncio.run(coro)

def test_basic_pub_sub():
    EventBus._instance = None
    bus = EventBus.get_instance()
    
    received = []
    def callback(event):
        received.append(event)
    
    bus.subscribe(EventType.TARGET_DISCOVERED, callback)
    event = RuntimeEvent(EventType.TARGET_DISCOVERED, {"url": "example.com"})
    
    run_async(bus.publish(event))
    
    assert len(received) == 1
    assert received[0].event_id == event.event_id

def test_deduplication():
    EventBus._instance = None
    bus = EventBus.get_instance()
    
    received = []
    def callback(event):
        received.append(event)
    
    bus.subscribe(EventType.TARGET_DISCOVERED, callback)
    event = RuntimeEvent(EventType.TARGET_DISCOVERED, {"url": "example.com"})
    
    run_async(bus.publish(event))
    run_async(bus.publish(event)) # Duplicate
    
    assert len(received) == 1

def test_persistence():
    EventBus._instance = None
    mock_state = MockStateManager()
    bus = EventBus.initialize(mock_state)
    
    event = RuntimeEvent(EventType.TARGET_DISCOVERED, {"url": "example.com"})
    run_async(bus.publish(event))
    
    history = mock_state.read("runtime_events.json")
    assert len(history["events"]) == 1
    assert history["events"][0]["event_id"] == event.event_id

def test_retries_and_dlq():
    EventBus._instance = None
    bus = EventBus.get_instance()
    
    fail_count = 0
    async def failing_callback(event):
        nonlocal fail_count
        fail_count += 1
        raise RuntimeError("Delivery failed")
    
    bus.subscribe(EventType.TARGET_DISCOVERED, failing_callback)
    event = RuntimeEvent(EventType.TARGET_DISCOVERED, {"url": "example.com"})
    
    run_async(bus.publish(event))
    
    assert len(bus.delivery.get_dlq()) == 1
    assert bus.delivery.get_dlq()[0].event_id == event.event_id

def test_replay():
    EventBus._instance = None
    bus = EventBus.get_instance()
    
    received = []
    def callback(event):
        received.append(event)
    
    bus.subscribe(EventType.TARGET_DISCOVERED, callback)
    
    event = RuntimeEvent(EventType.TARGET_DISCOVERED, {"url": "example.com"})
    run_async(bus.publish(event))
    
    received.clear()
    run_async(bus.replay(start_timestamp="0"))
    
    assert len(received) == 1
    assert received[0].event_id == event.event_id

def test_wait_for():
    EventBus._instance = None
    bus = EventBus.get_instance()
    
    async def delayed_publish():
        await asyncio.sleep(0.1)
        event = RuntimeEvent(EventType.TARGET_DISCOVERED, {"url": "example.com"})
        await bus.publish(event)
        return event

    async def run_test():
        publish_task = asyncio.create_task(delayed_publish())
        event = await bus.wait_for(EventType.TARGET_DISCOVERED, timeout=1.0)
        await publish_task
        return event

    event = run_async(run_test())
    assert event is not None
    assert event.event_type == EventType.TARGET_DISCOVERED
