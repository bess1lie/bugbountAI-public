import asyncio
from unittest.mock import MagicMock
from framework.dashboard.cache import DashboardCache
from framework.dashboard.snapshots import SnapshotManager
from framework.dashboard.live import LiveRuntimeView
from framework.events.bus import EventBus
from framework.monitoring.runtime_monitor import RuntimeMonitor

def run_async(coro):
    return asyncio.run(coro)

def test_snapshot_versioning():
    cache = DashboardCache()
    sm = SnapshotManager(cache)
    
    s1 = sm.create_snapshot({"data": 1})
    s2 = sm.create_snapshot({"data": 2})
    
    assert s1.version == 1
    assert s2.version == 2
    assert sm.get_latest().version == 2
    assert cache.get("latest_runtime_snapshot").version == 2

def test_live_view_updates():
    EventBus._instance = None
    bus = EventBus.get_instance()
    sm = SnapshotManager(DashboardCache())
    monitor = MagicMock(spec=RuntimeMonitor)
    
    live = LiveRuntimeView(bus, sm, monitor)
    
    # Publish event
    from framework.events.models import RuntimeEvent, EventType
    event = RuntimeEvent(EventType.TARGET_STARTED, {}, target_id="t1")
    
    run_async(bus.publish(event))
    
    state = live.get_live_state()
    assert state["live_updates"]["last_active_target"] == "t1"
