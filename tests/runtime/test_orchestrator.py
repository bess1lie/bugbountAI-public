import asyncio
from framework.runtime.orchestrator import Orchestrator
from framework.runtime.context import RuntimeContext
from framework.notifications.config import NotificationConfig
from framework.target_manager.manager import TargetManager

class MockStateManager:
    def __init__(self):
        self.storage = {}
    def read(self, filename): return self.storage.get(filename, [])
    def write(self, filename, data, role=None, reason=None): self.storage[filename] = data

def test_orchestrator_startup():
    sm = MockStateManager()
    config = NotificationConfig()
    tm = TargetManager(sm)
    
    orchestrator = Orchestrator(sm, config, tm)
    
    # Use asyncio.run because start() is async
    context = asyncio.run(orchestrator.start())
    
    assert isinstance(context, RuntimeContext)
    assert context.state_manager == sm
    assert context.target_manager == tm
    assert context.event_bus is not None
    assert context.notification_manager is not None
    assert context.health_monitor is not None

def test_orchestrator_shutdown():
    sm = MockStateManager()
    config = NotificationConfig()
    tm = TargetManager(sm)
    
    orchestrator = Orchestrator(sm, config, tm)
    asyncio.run(orchestrator.start())
    
    # Should shutdown without error
    asyncio.run(orchestrator.stop())

def test_runtime_context_access():
    sm = MockStateManager()
    config = NotificationConfig()
    tm = TargetManager(sm)
    
    orchestrator = Orchestrator(sm, config, tm)
    asyncio.run(orchestrator.start())
    
    context = orchestrator.get_context()
    assert context.event_bus is not None
    assert context.metrics_collector is not None
