import os
import time
import pytest
import threading
from orchestrator.state import StateManager
from orchestrator.queue import TaskQueue, Task, TaskStatus, Phase
from orchestrator.watchdog import Watchdog
from orchestrator.scheduler import Scheduler

STATE_FILE = "tests/test_state.json"

@pytest.fixture
def state_manager():
    sm = StateManager(state_file=STATE_FILE)
    sm.reset()
    yield sm
    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)

@pytest.fixture
def task_queue(state_manager):
    return TaskQueue(state_manager=state_manager)

def test_state_manager_lifecycle(state_manager):
    # Test set/get
    state_manager.set("key1", "value1")
    assert state_manager.get("key1") == "value1"

    # Test update
    state_manager.update({"key1": "value1_updated", "key2": 123})
    assert state_manager.get("key1") == "value1_updated"
    assert state_manager.get("key2") == 123

    # Test delete
    state_manager.delete("key1")
    assert state_manager.get("key1") is None

    # Test persistence
    state_manager.set("persist_key", "persist_value")
    # Simulate restart by creating new instance
    new_sm = StateManager(state_file=STATE_FILE)
    assert new_sm.get("persist_key") == "persist_value"

def test_task_queue_logic(task_queue):
    # Test add and get next (priority)
    t1 = Task(program_name="low_prio", priority=10)
    t2 = Task(program_name="high_prio", priority=100)
    t3 = Task(program_name="mid_prio", priority=50)
    
    task_queue.add_task(t1)
    task_queue.add_task(t2)
    task_queue.add_task(t3)

    assert task_queue.get_next().program_name == "high_prio"
    
    # Simulate the scheduler's behavior: update status after getting task
    task_queue.update_status("high_prio", TaskStatus.RUNNING)
    
    assert task_queue.get_next().program_name == "mid_prio"

    # Simulate the scheduler's behavior: update status after getting task
    task_queue.update_status("mid_prio", TaskStatus.RUNNING)

    assert task_queue.get_next().program_name == "low_prio"

    # Test update status
    task_queue.update_status("high_prio", TaskStatus.RUNNING)
    task_queue.update_status("mid_prio", TaskStatus.RUNNING)
    assert task_queue.get_next().program_name == "low_prio"

    # Test phase advancement
    task_queue.set_phase("high_prio", Phase.EXHAUSTED)
    task_queue.update_status("high_prio", TaskStatus.EXHAUSTED)
    task_queue.set_phase("mid_prio", Phase.EXHAUSTED)
    task_queue.update_status("mid_prio", TaskStatus.EXHAUSTED)

    # Test remove
    task_queue.remove_task("mid_prio")
    assert task_queue.get_next().program_name == "low_prio"

def test_watchdog_hung_detection(task_queue):
    watchdog = Watchdog(task_queue=task_queue, timeout_seconds=1)
    
    t1 = Task(program_name="running_task", priority=10)
    task_queue.add_task(t1)
    task_queue.update_status("running_task", TaskStatus.RUNNING)
    
    # Task is fresh, should not be hung
    assert len(watchdog.check_hung_tasks()) == 0

    # Wait for timeout
    time.sleep(1.5)
    
    # Now it should be hung
    hung = watchdog.check_hung_tasks()
    assert len(hung) == 1
    assert hung[0]["program_name"] == "running_task"

def test_scheduler_integration(state_manager, task_queue):
    watchdog = Watchdog(task_queue=task_queue, timeout_seconds=10)
    
    execution_log = []

    def dummy_executor(task: Task) -> bool:
        execution_log.append(task.program_name)
        return True

    scheduler = Scheduler(
        state_manager=state_manager,
        task_queue=task_queue,
        watchdog=watchdog,
        executor_callback=dummy_executor
    )

    # Add a task
    task_queue.add_task(Task(program_name="test_task", priority=1))

    # Run scheduler in a thread so we can stop it
    scheduler_thread = threading.Thread(target=scheduler.run)
    scheduler_thread.start()

    # Give it a moment to execute
    time.sleep(1)
    
    scheduler.stop()
    scheduler_thread.join(timeout=5)

    assert "test_task" in execution_log
    # The dummy executor always succeeds, so task advances through all phases to EXHAUSTED
    task = task_queue.get_all_tasks()[0]
    assert task.status == TaskStatus.EXHAUSTED
    assert task.phase == Phase.EXHAUSTED


def test_state_all_property(state_manager):
    state_manager.set("a", 1)
    state_manager.set("b", 2)
    all_data = state_manager.all
    assert all_data == {"a": 1, "b": 2}


def test_state_corrupt_json_file():
    corrupt_file = "tests/test_corrupt_state.json"
    with open(corrupt_file, "w") as f:
        f.write("{invalid json")
    sm = StateManager(state_file=corrupt_file)
    assert sm.get("anything") is None
    os.remove(corrupt_file)


def test_state_io_error_on_save():
    sm = StateManager(state_file="/nonexistent/dir/state.json")
    sm.set("key", "value")


def test_scheduler_task_failure(state_manager, task_queue):
    watchdog = Watchdog(task_queue=task_queue, timeout_seconds=10)

    def failing_executor(task: Task) -> bool:
        return False

    scheduler = Scheduler(
        state_manager=state_manager,
        task_queue=task_queue,
        watchdog=watchdog,
        executor_callback=failing_executor
    )

    task_queue.add_task(Task(program_name="fail_task", priority=1))

    scheduler_thread = threading.Thread(target=scheduler.run)
    scheduler_thread.start()
    time.sleep(1)
    scheduler.stop()
    scheduler_thread.join(timeout=5)

    assert task_queue.get_all_tasks()[0].status == TaskStatus.FAILED


def test_scheduler_exception_handling(state_manager, task_queue):
    watchdog = Watchdog(task_queue=task_queue, timeout_seconds=10)

    def exploding_executor(task: Task) -> bool:
        raise RuntimeError("Unexpected error")

    scheduler = Scheduler(
        state_manager=state_manager,
        task_queue=task_queue,
        watchdog=watchdog,
        executor_callback=exploding_executor
    )

    task_queue.add_task(Task(program_name="explode_task", priority=1))

    scheduler_thread = threading.Thread(target=scheduler.run)
    scheduler_thread.start()
    time.sleep(1)
    scheduler.stop()
    scheduler_thread.join(timeout=5)

    assert task_queue.get_all_tasks()[0].status == TaskStatus.FAILED


def test_scheduler_watchdog_degraded(state_manager, task_queue):
    watchdog = Watchdog(task_queue=task_queue, timeout_seconds=1)
    watchdog_log = []

    def logging_executor(task: Task) -> bool:
        watchdog_log.append(task.program_name)
        # Sleep long enough for watchdog to trigger
        time.sleep(3)
        return True

    scheduler = Scheduler(
        state_manager=state_manager,
        task_queue=task_queue,
        watchdog=watchdog,
        executor_callback=logging_executor
    )

    t = Task(program_name="long_task", priority=1)
    task_queue.add_task(t)

    scheduler_thread = threading.Thread(target=scheduler.run)
    scheduler_thread.start()
    time.sleep(2)
    scheduler.stop()
    scheduler_thread.join(timeout=5)
