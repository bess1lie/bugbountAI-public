import asyncio
from unittest.mock import MagicMock
from framework.runtime.checkpoint import CheckpointManager
from framework.runtime.lock import RuntimeLock
from framework.state_manager.manager import StateManager

def run_async(coro):
    return asyncio.run(coro)

def test_create_snapshot():
    async def _test():
        sm = MagicMock(spec=StateManager)
        sm.create_checkpoint.return_value = {"checkpoint_id": "cp_123"}
        rl = RuntimeLock()
        
        cm = CheckpointManager(sm, rl)
        
        checkpoint = await cm.create_snapshot(trigger="test")
        
        assert checkpoint["checkpoint_id"] == "cp_123"
        sm.create_checkpoint.assert_called_once_with(trigger="test")

    run_async(_test())

def test_restore_latest():
    async def _test():
        sm = MagicMock(spec=StateManager)
        sm.restore_checkpoint.return_value = {"checkpoint_id": "cp_123"}
        rl = RuntimeLock()
        
        cm = CheckpointManager(sm, rl)
        
        checkpoint = await cm.restore_latest()
        
        assert checkpoint["checkpoint_id"] == "cp_123"
        sm.restore_checkpoint.assert_called_once()

    run_async(_test())

def test_restore_none():
    async def _test():
        sm = MagicMock(spec=StateManager)
        sm.restore_checkpoint.return_value = None
        rl = RuntimeLock()
        
        cm = CheckpointManager(sm, rl)
        
        checkpoint = await cm.restore_latest()
        
        assert checkpoint is None
        sm.restore_checkpoint.assert_called_once()

    run_async(_test())
