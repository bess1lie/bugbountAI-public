import time
import logging
from typing import List, Dict, Any


class Watchdog:
    """
    Monitors the health of the agent and its tasks.
    Detects hung tasks and monitors system resources.
    """

    def __init__(self, task_queue: Any, timeout_seconds: int = 300):
        self.task_queue = task_queue
        self.timeout_seconds = timeout_seconds
        self.logger = logging.getLogger("orchestrator.watchdog")

    def check_hung_tasks(self) -> List[Dict[str, Any]]:
        """
        Identifies tasks that are in RUNNING state but haven't been updated.
        """
        hung_tasks = []
        now = time.time()
        all_tasks = self.task_queue.get_all_tasks()

        for task in all_tasks:
            # If task is running and has not been updated within the timeout
            if task.status.value == "running" and (now - task.updated_at) > self.timeout_seconds:
                hung_tasks.append({
                    "program_name": task.program_name,
                    "last_update": task.updated_at,
                    "duration": now - task.updated_at
                })
        
        if hung_tasks:
            self.logger.warning(f"Detected {len(hung_tasks)} hung tasks: {hung_tasks}")
            
        return hung_tasks

    def run_health_check(self) -> Dict[str, Any]:
        """
        Performs a general health check of the orchestrator.
        """
        hung_tasks = self.check_hung_tasks()
        
        return {
            "status": "healthy" if not hung_tasks else "degraded",
            "hung_tasks_count": len(hung_tasks),
            "timestamp": time.time()
        }
