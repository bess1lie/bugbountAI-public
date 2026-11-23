from __future__ import annotations

import logging
from typing import Any, Optional, Dict
from framework.state_manager.manager import StateManager
from framework.runtime.lock import RuntimeLock

logger = logging.getLogger(__name__)

class CheckpointManager:
    """
    Orchestrates runtime state checkpoints and rollbacks.
    Ensures consistency by coordinating with the RuntimeLock.
    """
    def __init__(self, state_manager: StateManager, runtime_lock: RuntimeLock) -> None:
        self.state_manager = state_manager
        self.runtime_lock = runtime_lock

    async def create_snapshot(self, trigger: str = "explicit") -> Dict[str, Any]:
        """
        Creates a consistent snapshot of the entire runtime state.
        Acquires a global lock to ensure no state updates happen during the process.
        """
        async with self.runtime_lock.lock("global"):
            logger.info("CheckpointManager: creating consistent snapshot (trigger=%s)...", trigger)
            try:
                checkpoint = self.state_manager.create_checkpoint(trigger=trigger)
                logger.info("CheckpointManager: snapshot created successfully: %s", checkpoint.get("checkpoint_id"))
                return checkpoint
            except Exception as e:
                logger.error("CheckpointManager: failed to create snapshot: %s", e)
                raise

    async def restore_latest(self) -> Optional[Dict[str, Any]]:
        """
        Restores the runtime state to the latest consistent checkpoint.
        Acquires a global lock to prevent any concurrent state mutations.
        """
        async with self.runtime_lock.lock("global"):
            logger.info("CheckpointManager: initiating state rollback...")
            try:
                checkpoint = self.state_manager.restore_checkpoint()
                if checkpoint:
                    logger.info("CheckpointManager: state restored to %s", checkpoint.get("checkpoint_id"))
                else:
                    logger.warning("CheckpointManager: no valid checkpoint found for restoration")
                return checkpoint
            except Exception as e:
                logger.error("CheckpointManager: failed to restore state: %s", e)
                raise
