import time
import logging
import signal
from typing import Callable

from orchestrator.state import StateManager
from orchestrator.queue import TaskQueue, Task, TaskStatus, Phase, PHASE_ORDER
from orchestrator.watchdog import Watchdog


class Scheduler:
    """
    The main orchestration loop. 
    Manages the lifecycle of tasks, drives phase transitions through the FSM,
    and triggers the watchdog.
    """

    def __init__(
        self, 
        state_manager: StateManager, 
        task_queue: TaskQueue, 
        watchdog: Watchdog,
        executor_callback: Callable[[Task], bool]
    ):
        self.state_manager = state_manager
        self.task_queue = task_queue
        self.watchdog = watchdog
        self.executor_callback = executor_callback
        
        self.logger = logging.getLogger("orchestrator.scheduler")
        self._running = False
        self._stop_requested = False

        # Signal handling for graceful shutdown
        signal.signal(signal.SIGINT, self._handle_exit)
        signal.signal(signal.SIGTERM, self._handle_exit)

    def _handle_exit(self, signum, frame) -> None:
        self.logger.info(f"Received signal {signum}. Shutting down gracefully...")
        self._stop_requested = True

    def run(self) -> None:
        """Starts the main scheduling loop with FSM phase transitions."""
        self._running = True
        self.logger.info("Scheduler started.")

        while self._running and not self._stop_requested:
            try:
                # 1. Watchdog check
                health = self.watchdog.run_health_check()
                if health["status"] == "degraded":
                    self.logger.warning(f"Watchdog alert: {health['hung_tasks_count']} hung tasks detected.")

                # 2. Get next task (only QUEUED tasks)
                task = self.task_queue.get_next()

                if task:
                    self.logger.info(f"Starting task: {task.program_name} (Priority: {task.priority})")
                    self.task_queue.update_status(task.program_name, TaskStatus.RUNNING)
                    
                    # 3. Execute current phase
                    success = self.executor_callback(task)

                    # 4. Phase transition: advance to next phase on success
                    if success:
                        new_phase = self.task_queue.advance_phase(task.program_name)
                        if new_phase is None:
                            self.logger.info(f"Program exhausted: {task.program_name}")
                            self.task_queue.update_status(task.program_name, TaskStatus.EXHAUSTED)
                        else:
                            self.logger.info(
                                f"Phase complete: {task.program_name} → {new_phase.value}"
                            )
                            # Re-queue for next phase cycle
                            self.task_queue.update_status(task.program_name, TaskStatus.QUEUED)
                    else:
                        self.logger.error(f"Phase failed: {task.program_name}")
                        self.task_queue.update_status(task.program_name, TaskStatus.FAILED)
                else:
                    # Check if all tasks are EXHAUSTED
                    all_tasks = self.task_queue.get_all_tasks()
                    if all_tasks and all(t.status == TaskStatus.EXHAUSTED for t in all_tasks):
                        self.logger.info("All programs exhausted. Scheduler idle.")
                        time.sleep(10)
                    else:
                        self.logger.info("No tasks in queue. Sleeping...")
                        time.sleep(5)

            except Exception as e:
                self.logger.exception(f"Error in main loop: {e}")
                if task:
                    self.task_queue.update_status(task.program_name, TaskStatus.FAILED)
                time.sleep(5)

        self._running = False
        self.logger.info("Scheduler stopped.")

    def stop(self) -> None:
        """Signals the loop to stop."""
        self._stop_requested = True
