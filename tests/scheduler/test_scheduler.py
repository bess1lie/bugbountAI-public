from __future__ import annotations

import pytest

from framework.capabilities import (
    CapabilityRegistry,
    register_all_capabilities,
)
from framework.scheduler import (
    ParallelScheduler,
    TaskDefinition,
    TaskPriority,
    TaskStatus,
)


@pytest.fixture
def registry():
    CapabilityRegistry.reset_instance()
    registry = CapabilityRegistry.get_instance()
    register_all_capabilities()
    yield registry
    CapabilityRegistry.reset_instance()


@pytest.fixture
def scheduler():
    ParallelScheduler.reset_instance()
    scheduler = ParallelScheduler.get_instance()
    yield scheduler
    ParallelScheduler.reset_instance()


class TestTaskDefinition:
    def test_create_task(self) -> None:
        task = TaskDefinition(
            task_id="task1",
            target_id="t_default",
            name="Test Task",
            capability_id="discover_api",
            input_data={"target": "https://example.com"},
        )
        assert task.task_id == "task1"
        assert task.capability_id == "discover_api"

    def test_to_dict_from_dict(self) -> None:
        task = TaskDefinition(
            task_id="task1",
            target_id="t_default",
            name="Test Task",
            capability_id="discover_api",
            priority=TaskPriority.HIGH,
        )
        data = task.to_dict()
        restored = TaskDefinition.from_dict(data)
        assert restored.task_id == task.task_id
        assert restored.priority == task.priority



class TestParallelScheduler:
    def test_add_task(self, scheduler: ParallelScheduler) -> None:
        task = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api")
        scheduler.add_task(task)
        state = scheduler.get_state()
        assert state.total_tasks == 1
        assert state.pending_tasks == 1

    def test_add_tasks(self, scheduler: ParallelScheduler) -> None:
        tasks = [
            TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api"),
            TaskDefinition(task_id="t2", target_id="t_default", name="Task 2", capability_id="discover_parameters"),
        ]
        scheduler.add_tasks(tasks)
        state = scheduler.get_state()
        assert state.total_tasks == 2


    def test_schedule_single_task(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        task = TaskDefinition(
            task_id="t1",
            target_id="t_default",
            name="Discover API",
            capability_id="discover_api",
            input_data={"target": "https://example.com"},
        )
        scheduler.add_task(task)
        results = scheduler.schedule()
        assert len(results) == 1
        assert results[0].status == TaskStatus.COMPLETED

    def test_schedule_multiple_tasks(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        tasks = [
            TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api", input_data={"target": "https://example.com"}),
            TaskDefinition(task_id="t2", target_id="t_default", name="Task 2", capability_id="discover_parameters", input_data={"url": "https://example.com?page=1"}),
        ]
        scheduler.add_tasks(tasks)
        results = scheduler.schedule()
        assert len(results) == 2
        assert all(r.status == TaskStatus.COMPLETED for r in results)

    def test_schedule_with_dependencies(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        task1 = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api", input_data={"target": "https://example.com"})
        task2 = TaskDefinition(task_id="t2", target_id="t_default", name="Task 2", capability_id="discover_parameters", input_data={"url": "https://example.com"}, dependencies=["t1"])
        scheduler.add_task(task1)
        scheduler.add_task(task2)
        results = scheduler.schedule()
        assert len(results) == 2
        assert all(r.status == TaskStatus.COMPLETED for r in results)


    def test_schedule_with_failure(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        task = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="nonexistent_capability")
        scheduler.add_task(task)
        results = scheduler.schedule()
        assert len(results) == 1
        assert results[0].status == TaskStatus.FAILED

    def test_cancel(self, scheduler: ParallelScheduler) -> None:
        task = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api")
        scheduler.add_task(task)
        scheduler.cancel()
        state = scheduler.get_state()
        assert state.cancelled_tasks == 1

    def test_get_result(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        task = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api", input_data={"target": "https://example.com"})
        scheduler.add_task(task)
        scheduler.schedule()
        result = scheduler.get_result("t1")
        assert result is not None
        assert result.task_id == "t1"

    def test_get_all_results(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        tasks = [
            TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api", input_data={"target": "https://example.com"}),
            TaskDefinition(task_id="t2", target_id="t_default", name="Task 2", capability_id="discover_parameters", input_data={"url": "https://example.com"}),
        ]
        scheduler.add_tasks(tasks)
        scheduler.schedule()
        results = scheduler.get_all_results()
        assert len(results) == 2

    def test_get_statistics(self, scheduler: ParallelScheduler, registry: CapabilityRegistry) -> None:
        task = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api", input_data={"target": "https://example.com"})
        scheduler.add_task(task)
        scheduler.schedule()
        stats = scheduler.get_statistics()
        assert "state" in stats
        assert "tasks" in stats

    def test_clear(self, scheduler: ParallelScheduler) -> None:
        task = TaskDefinition(task_id="t1", target_id="t_default", name="Task 1", capability_id="discover_api")
        scheduler.add_task(task)
        scheduler.clear()
        state = scheduler.get_state()
        assert state.total_tasks == 0
