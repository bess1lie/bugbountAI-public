import os
import threading
import time
import pytest
from unittest.mock import MagicMock
from orchestrator.state import StateManager
from orchestrator.queue import TaskQueue, Task, TaskStatus, Phase
from orchestrator.watchdog import Watchdog
from orchestrator.scheduler import Scheduler
from executor.executor import Executor
from framework.execution_engine import ExecutionEngine, ExecutionRecord, ExecutionTask
from framework.core.adapter_base import AdapterResult

STATE_FILE = "tests/test_integration_state.json"


@pytest.fixture
def integration_setup():
    sm = StateManager(state_file=STATE_FILE)
    sm.reset()
    tq = TaskQueue(state_manager=sm)
    wd = Watchdog(task_queue=tq, timeout_seconds=10)

    # Create a mock ExecutionEngine that returns success
    mock_engine = MagicMock(spec=ExecutionEngine)
    mock_engine.execute.return_value = ExecutionRecord(
        task=ExecutionTask(capability_id="test", target="example.com"),
        result=AdapterResult(success=True, data=[{"result": "ok"}]),
        adapter_name="test_adapter",
        run_id="run_001",
        timestamp="2025-01-01T00:00:00",
    )

    executor = Executor(execution_engine=mock_engine)
    scheduler = Scheduler(
        state_manager=sm,
        task_queue=tq,
        watchdog=wd,
        executor_callback=executor.execute_task,
    )

    yield {
        "sm": sm,
        "tq": tq,
        "wd": wd,
        "executor": executor,
        "scheduler": scheduler,
        "mock_engine": mock_engine,
    }

    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)


def test_full_execution_cycle(integration_setup):
    setup = integration_setup
    tq = setup["tq"]
    scheduler = setup["scheduler"]
    mock_engine = setup["mock_engine"]

    # Add a task with capability_id and target
    tq.add_task(Task(
        program_name="integration_test",
        priority=10,
        metadata={
            "capability_id": "subdomain_enumeration",
            "target": "example.com",
        },
    ))

    scheduler_thread = threading.Thread(target=scheduler.run)
    scheduler_thread.daemon = True
    scheduler_thread.start()

    start_time = time.time()
    success = False
    while time.time() - start_time < 10:
        task = tq.get_all_tasks()[0]
        # Task should advance from QUEUED phase to the next phase
        if task.phase != Phase.QUEUED:
            success = True
            break
        elif task.status == TaskStatus.FAILED:
            break
        time.sleep(0.5)

    scheduler.stop()
    scheduler_thread.join(timeout=2)

    assert success is True
    task = tq.get_all_tasks()[0]
    assert task.phase != Phase.QUEUED
    assert task.phase != Phase.FAILED
    # Task advanced through phases as scheduler re-queued it
    mock_engine.execute.assert_called()
