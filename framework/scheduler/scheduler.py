from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Optional

from framework.capabilities.registry import CapabilityRegistry
from framework.scheduler.models import (
    SchedulerState,
    TaskDefinition,
    TaskResult,
    TaskStatus,
)
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import TargetState

logger = logging.getLogger(__name__)


class ParallelScheduler:
    _instance: ParallelScheduler | None = None

    def __init__(
        self, 
        max_workers: int = 4, 
        target_manager: Optional[TargetManager] = None
    ):
        self._max_workers = max_workers
        self.tm = target_manager
        self._tasks: dict[str, TaskDefinition] = {}
        self._results: dict[str, TaskResult] = {}
        self._task_status: dict[str, TaskStatus] = {}
        self._lock = threading.Lock()
        self._state = SchedulerState()
        self._cancelled = False

        if ParallelScheduler._instance is None:
            ParallelScheduler._instance = self

    @classmethod
    def get_instance(cls) -> ParallelScheduler:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def add_task(self, task: TaskDefinition) -> None:
        with self._lock:
            self._tasks[task.task_id] = task
            self._task_status[task.task_id] = TaskStatus.PENDING
            self._state.total_tasks += 1
            self._state.pending_tasks += 1

    def add_tasks(self, tasks: list[TaskDefinition]) -> None:
        for task in tasks:
            self.add_task(task)

    def schedule(self) -> list[TaskResult]:
        self._cancelled = False
        self._state.started_at = self._current_timestamp()

        execution_order = self._resolve_dependencies()

        results: list[TaskResult] = []

        with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
            for batch in execution_order:
                if self._cancelled:
                    break

                batch_results = self._execute_batch(executor, batch)
                results.extend(batch_results)

                for result in batch_results:
                    if result.status == TaskStatus.FAILED:
                        self._handle_failure(result.task_id)

        self._state.completed_at = self._current_timestamp()

        return results

    def _resolve_dependencies(self) -> list[list[str]]:
        batches: list[list[str]] = []
        completed: set[str] = set()
        remaining = set(self._tasks.keys())

        while remaining:
            batch = []
            for task_id in list(remaining):
                task = self._tasks[task_id]
                if all(dep in completed for dep in task.dependencies):
                    batch.append(task_id)

            if not batch:
                logger.warning("Dependency deadlock detected, scheduling remaining tasks")
                batch = list(remaining)

            for task_id in batch:
                remaining.remove(task_id)
                completed.add(task_id)

            batches.append(batch)

        return batches

    def _execute_batch(self, executor: ThreadPoolExecutor, batch: list[str]) -> list[TaskResult]:
        futures = {}
        for task_id in batch:
            if self._cancelled:
                break

            task = self._tasks[task_id]
            
            # TargetManager Integration: Check if target is available
            if self.tm:
                target = self.tm.get_target(task.target_id)
                if not target or target.status not in (TargetState.QUEUED, TargetState.SCANNING):
                    logger.warning("Task %s skipped: target %s unavailable (state=%s)", 
                                   task_id, task.target_id, target.status if target else "None")
                    # Mark as cancelled/skipped
                    with self._lock:
                        self._task_status[task_id] = TaskStatus.CANCELLED
                        self._state.pending_tasks -= 1
                        self._state.cancelled_tasks += 1
                    
                    # Create a dummy result for the batch to continue
                    result = TaskResult(
                        task_id=task_id,
                        status=TaskStatus.CANCELLED,
                        error="Target unavailable or paused",
                    )
                    # We can't easily return it from the future, so we'll handle it outside.
                    # But for simplicity, let's just not submit it and add it to results later.
                    continue

            future = executor.submit(self._execute_task, task)
            futures[future] = task_id

            with self._lock:
                self._task_status[task_id] = TaskStatus.RUNNING
                self._state.pending_tasks -= 1
                self._state.running_tasks += 1

        results: list[TaskResult] = []
        # Handle skipped tasks that weren't submitted
        submitted_ids = set(futures.values())
        for task_id in batch:
            if task_id not in submitted_ids:
                results.append(TaskResult(
                    task_id=task_id,
                    status=TaskStatus.CANCELLED,
                    error="Target unavailable or paused",
                ))

        for future in as_completed(futures):
            task_id = futures[future]
            try:
                result = future.result()
                results.append(result)
                self._results[task_id] = result

                with self._lock:
                    self._state.running_tasks -= 1
                    if result.status == TaskStatus.COMPLETED:
                        self._state.completed_tasks += 1
                    elif result.status == TaskStatus.FAILED:
                        self._state.failed_tasks += 1
                    elif result.status == TaskStatus.CANCELLED:
                        self._state.cancelled_tasks += 1

                    self._state.total_execution_time_ms += result.execution_time_ms

            except Exception as e:
                logger.error("Task %s raised exception: %s", task_id, e)
                result = TaskResult(
                    task_id=task_id,
                    status=TaskStatus.FAILED,
                    error=str(e),
                )
                results.append(result)
                self._results[task_id] = result

                with self._lock:
                    self._state.running_tasks -= 1
                    self._state.failed_tasks += 1

        return results

    def _execute_task(self, task: TaskDefinition) -> TaskResult:
        start_time = time.monotonic()
        started_at = self._current_timestamp()

        registry = CapabilityRegistry.get_instance()
        capability = registry.get(task.capability_id)

        if not capability:
            return TaskResult(
                task_id=task.task_id,
                status=TaskStatus.FAILED,
                error=f"Capability not found: {task.capability_id}",
                started_at=started_at,
                completed_at=self._current_timestamp(),
            )

        retry_count = 0
        last_error = ""

        while retry_count <= task.max_retries:
            if self._cancelled:
                return TaskResult(
                    task_id=task.task_id,
                    status=TaskStatus.CANCELLED,
                    started_at=started_at,
                    completed_at=self._current_timestamp(),
                )

            try:
                cap_result = capability.execute(task.input_data)

                if cap_result.success:
                    execution_time = (time.monotonic() - start_time) * 1000
                    return TaskResult(
                        task_id=task.task_id,
                        status=TaskStatus.COMPLETED,
                        output=cap_result.output,
                        execution_time_ms=execution_time,
                        retry_count=retry_count,
                        started_at=started_at,
                        completed_at=self._current_timestamp(),
                    )
                else:
                    last_error = cap_result.error
                    retry_count += 1
                    if retry_count <= task.max_retries:
                        logger.warning("Task %s failed, retrying (%d/%d)", task.task_id, retry_count, task.max_retries)

            except Exception as e:
                last_error = str(e)
                retry_count += 1
                if retry_count <= task.max_retries:
                    logger.warning("Task %s raised exception, retrying (%d/%d)", task.task_id, retry_count, task.max_retries)

        execution_time = (time.monotonic() - start_time) * 1000
        return TaskResult(
            task_id=task.task_id,
            status=TaskStatus.FAILED,
            error=last_error,
            execution_time_ms=execution_time,
            retry_count=retry_count,
            started_at=started_at,
            completed_at=self._current_timestamp(),
        )

    def _handle_failure(self, task_id: str) -> None:
        dependent_tasks = [
            tid for tid, task in self._tasks.items()
            if task_id in task.dependencies
        ]

        for dep_task_id in dependent_tasks:
            with self._lock:
                if self._task_status.get(dep_task_id) == TaskStatus.PENDING:
                    self._task_status[dep_task_id] = TaskStatus.CANCELLED
                    self._state.pending_tasks -= 1
                    self._state.cancelled_tasks += 1

                    self._results[dep_task_id] = TaskResult(
                        task_id=dep_task_id,
                        status=TaskStatus.CANCELLED,
                        error=f"Dependency {task_id} failed",
                    )

    def cancel(self) -> None:
        self._cancelled = True
        with self._lock:
            for task_id, status in self._task_status.items():
                if status == TaskStatus.PENDING:
                    self._task_status[task_id] = TaskStatus.CANCELLED
                    self._state.pending_tasks -= 1
                    self._state.cancelled_tasks += 1

    def get_result(self, task_id: str) -> TaskResult | None:
        return self._results.get(task_id)

    def get_all_results(self) -> list[TaskResult]:
        return list(self._results.values())

    def get_state(self) -> SchedulerState:
        return self._state

    def get_statistics(self) -> dict[str, Any]:
        return {
            "state": self._state.to_dict(),
            "tasks": {
                task_id: {
                    "status": status.value,
                    "has_result": task_id in self._results,
                }
                for task_id, status in self._task_status.items()
            },
        }

    def clear(self) -> None:
        with self._lock:
            self._tasks.clear()
            self._results.clear()
            self._task_status.clear()
            self._state = SchedulerState()
            self._cancelled = False

    def _current_timestamp(self) -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).isoformat()
