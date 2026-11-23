import pytest
import asyncio
from framework.runtime.lock import RuntimeLock

def run_async(coro):
    return asyncio.run(coro)

def test_global_lock():
    async def _test():
        rl = RuntimeLock()
        
        locked = False
        async def task():
            nonlocal locked
            async with rl.lock():
                locked = True
                await asyncio.sleep(0.1)
                locked = False

        t1 = asyncio.create_task(task())
        await asyncio.sleep(0.01)
        assert locked is True
        
        acquired_second = False
        async def task2():
            nonlocal acquired_second
            async with rl.lock():
                acquired_second = True

        t2 = asyncio.create_task(task2())
        await asyncio.sleep(0.05)
        assert acquired_second is False
        
        await t1
        await t2
        assert acquired_second is True

    run_async(_test())

def test_named_locks():
    async def _test():
        rl = RuntimeLock()
        
        async def task_a():
            async with rl.lock("A"):
                await asyncio.sleep(0.1)
                return "A done"

        async def task_b():
            async with rl.lock("B"):
                await asyncio.sleep(0.1)
                return "B done"

        results = await asyncio.gather(task_a(), task_b())
        assert "A done" in results
        assert "B done" in results

    run_async(_test())

def test_lock_none_is_global():
    async def _test():
        rl = RuntimeLock()
        
        async def task_1():
            async with rl.lock(None):
                await asyncio.sleep(0.1)
                return True

        async def task_2():
            async with rl.lock("global"):
                return True

        t1 = asyncio.create_task(task_1())
        await asyncio.sleep(0.01)
        
        t2 = asyncio.create_task(task_2())
        try:
            await asyncio.wait_for(t2, timeout=0.05)
            pytest.fail("Task 2 should have been blocked by Task 1")
        except asyncio.TimeoutError:
            pass
        
        await t1
        # Task 2 was cancelled by wait_for, we can't await it anymore.
        # We just need to ensure Task 1 finished.

    run_async(_test())
