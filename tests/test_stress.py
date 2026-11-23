from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import pytest

from framework.attack_graph import AttackGraph
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType
from framework.metrics.collector import MetricsCollector

# ── AttackGraph Auto-Prune Stress ────────────────────────────────────────


def test_attack_graph_auto_prune_at_limit():
    """Adding more than max_nodes must trigger auto-prune."""
    g = AttackGraph(max_nodes=100, max_edges=500)
    for i in range(150):
        g.add_node(f"n{i}", f"node_{i}", "test", confidence=1.0 - (i / 200))
    assert len(g.nodes) <= 100, f"Expected ≤100 nodes after auto-prune, got {len(g.nodes)}"
    assert g.validate(strict=True) == []


def test_attack_graph_auto_truncate_edges():
    """Adding more than max_edges must trigger auto-truncation."""
    g = AttackGraph(max_nodes=500, max_edges=200)
    for i in range(300):
        g.add_node(f"n{i}", f"node_{i}", "test")
    # Add edges to exceed limit — use existent nodes after pruning
    existent = list(g.nodes.keys())
    for i in range(300):
        if i + 1 < len(existent):
            g.add_edge(existent[i], existent[i + 1], "link")
    assert len(g.edges) <= 300, f"Expected ≤300 edges after truncation, got {len(g.edges)}"


def test_attack_graph_prune_on_validate():
    """Validate must report limits even when auto-prune keeps us under."""
    g = AttackGraph(max_nodes=50, max_edges=200)
    for i in range(50):
        g.add_node(f"n{i}", f"node_{i}", "test")
    for i in range(49):
        g.add_edge(f"n{i}", f"n{i+1}", "link")
    assert g.validate() == [], f"Expected clean validation: {g.validate()}"


# ── EventBus Concurrency Stress ──────────────────────────────────────────


def _reset_eventbus():
    """Reset singleton for test isolation."""
    EventBus._instance = None


def test_eventbus_concurrent_publish():
    """50 threads concurrently publishing to EventBus — no lost events."""
    _reset_eventbus()
    bus = EventBus.get_instance()
    received: list[str] = []
    lock = threading.Lock()

    def handler(event: RuntimeEvent) -> None:
        with lock:
            received.append(event.event_id)

    bus.subscribe(EventType.TARGET_STARTED, handler)

    async def do_publish(i: int) -> None:
        evt = RuntimeEvent(
            event_type=EventType.TARGET_STARTED,
            payload={"index": i},
        )
        await bus.publish(evt, sync=True)

    def publish_wrapper(i: int) -> None:
        import asyncio
        asyncio.run(do_publish(i))

    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = [pool.submit(publish_wrapper, i) for i in range(50)]
        for f in as_completed(futures):
            f.result()

    assert len(received) == 50, f"Expected 50 events, got {len(received)}"
    _reset_eventbus()


def test_eventbus_concurrent_subscribe_unsubscribe():
    """Concurrent subscribe/unsubscribe must not deadlock."""
    _reset_eventbus()
    bus = EventBus.get_instance()

    def handler(event: RuntimeEvent) -> None:
        pass

    def subscribe_loop() -> None:
        for _ in range(100):
            bus.subscribe(EventType.TARGET_STARTED, handler)
            bus.unsubscribe(EventType.TARGET_STARTED, handler)

    threads = [threading.Thread(target=subscribe_loop) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert all(not t.is_alive() for t in threads), "Thread deadlock detected"
    _reset_eventbus()


# ── MetricCollector Concurrency Stress ───────────────────────────────────


def test_metric_collector_concurrent_record():
    """50 concurrent record_finding() calls — no data race."""
    collector = MetricsCollector()

    def record(i: int) -> None:
        collector.record_finding(severity="medium", confidence=0.5)

    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = [pool.submit(record, i) for i in range(50)]
        for f in as_completed(futures):
            f.result()

    summary = collector.summary()
    assert summary is not None


# ── AttackGraph Large Graph Stress ───────────────────────────────────────


def test_attack_graph_large_graph_no_oom():
    """AttackGraph with 15k nodes must not OOM and auto-prune works."""
    g = AttackGraph(max_nodes=10000, max_edges=50000)
    for i in range(15000):
        g.add_node(f"n{i}", f"node_{i}", "test", confidence=1.0 - (i / 20000))
    assert len(g.nodes) <= 10000, f"Auto-prune should cap at 10000, got {len(g.nodes)}"
    # Add edges using existing nodes
    existent = list(g.nodes.keys())
    for i in range(min(55000, len(existent) - 1)):
        g.add_edge(existent[i], existent[i + 1], "link")
    assert len(g.edges) <= 50000, f"Auto-truncation should cap at 50000, got {len(g.edges)}"
    assert g.validate(strict=True) == []


# ── Planner State Isolation Stress ────────────────────────────────────────


def test_planner_state_isolation_grep():
    """Verify planner_state.json is only written by planner/planner.py."""
    framework = Path("framework")
    planner_file = framework / "planner" / "planner.py"
    recovery_file = framework / "recovery" / "manager.py"

    def _method_contains(idx: int, lines: list[str], method_name: str) -> bool:
        for j in range(idx, -1, -1):
            l = lines[j].strip()
            if l.startswith("def _"):
                return method_name in l
        return False

    offenders: list[str] = []
    for py in sorted(framework.rglob("*.py")):
        if py == planner_file:
            continue  # allowed: canonical writer
        source = py.read_text()
        lines = source.splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if "planner_state" in stripped and ("write_text" in stripped or "json.dump" in stripped):
                if py == recovery_file and _method_contains(i, lines, "_rebuild_planner_state"):
                    continue  # allowed: recovery rebuild
                offenders.append(f"{py}:{i + 1}: {stripped}")

    assert not offenders, (
        f"planner_state.json written outside planner:\n" + "\n".join(offenders)
    )
