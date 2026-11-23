from __future__ import annotations

import logging
from framework.runtime.context import RuntimeContext

logger = logging.getLogger(__name__)

class RuntimeCLI:
    """
    Operator control interface for managing the Operational Runtime.
    Provides high-level commands for system control and observability.
    """
    def __init__(self, context: RuntimeContext) -> None:
        self.context = context

    async def execute(self, command: str, args: list[str] = []) -> str:
        """Executes a CLI command and returns the result as a string."""
        cmd_map = {
            "status": self._cmd_status,
            "checkpoint": self._cmd_checkpoint,
            "rollback": self._cmd_rollback,
            "halt": self._cmd_halt,
        }
        
        handler = cmd_map.get(command)
        if not handler:
            return f"Unknown command: {command}. Available: {', '.join(cmd_map.keys())}"
        
        try:
            return await handler(*args)
        except Exception as e:
            logger.error("RuntimeCLI: command %s failed: %s", command, e)
            return f"Error executing {command}: {str(e)}"

    async def _cmd_status(self) -> str:
        """Returns the overall runtime health and status."""
        health = self.context.health_monitor.get_overall_health()
        return f"Runtime Status: {health.value}\nTarget Manager: {len(self.context.target_manager.get_all_targets())} targets tracked"

    async def _cmd_checkpoint(self) -> str:
        """Triggers a manual state snapshot."""
        cp = await self.context.checkpoint_manager.create_snapshot(trigger="CLI")
        return f"Snapshot created successfully: {cp['checkpoint_id']}"

    async def _cmd_rollback(self) -> str:
        """Restores the runtime to the latest consistent checkpoint."""
        cp = await self.context.checkpoint_manager.restore_latest()
        if cp:
            return f"State restored to checkpoint: {cp['checkpoint_id']}"
        return "No valid checkpoint found for restoration"

    async def _cmd_halt(self) -> str:
        """Triggers the emergency kill switch."""
        await self.context.kill_switch.trigger(reason="CLI manual halt")
        return "Emergency halt triggered. System shutting down..."
