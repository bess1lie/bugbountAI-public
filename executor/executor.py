import logging
from framework.execution_engine import ExecutionEngine, ExecutionTask
from orchestrator.queue import Task


class Executor:
    """
    Orchestration bridge between the Orchestrator (Task) and the
    Framework (ExecutionEngine / Adapter).

    Translates a Task into an ExecutionTask and delegates to ExecutionEngine.
    """

    def __init__(self, execution_engine: ExecutionEngine):
        self.execution_engine = execution_engine
        self.logger = logging.getLogger("orchestrator.executor.executor")

    def execute_task(self, task: Task) -> bool:
        capability_id = task.metadata.get("capability_id")
        target = task.metadata.get("target") or task.program_name

        if not capability_id:
            self.logger.error(
                "Task %s has no capability_id in metadata", task.program_name
            )
            return False

        params = task.metadata.get("params", {})
        timeout = task.metadata.get("timeout", 120)

        execution_task = ExecutionTask(
            capability_id=capability_id,
            target=target,
            params=params,
            timeout=timeout,
        )

        self.logger.info(
            "Executing task %s via capability %s on %s",
            task.program_name, capability_id, target,
        )

        try:
            record = self.execution_engine.execute(execution_task)
            if record.result.success:
                self.logger.info("Task %s completed successfully", task.program_name)
                return True
            else:
                self.logger.error(
                    "Task %s failed: %s", task.program_name, record.result.error
                )
                return False
        except ValueError as e:
            self.logger.error("Task %s failed: %s", task.program_name, e)
            return False
