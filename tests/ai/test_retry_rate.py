
import pytest
import asyncio
from framework.ai.retry import RetryPolicy
from framework.ai.rate_limit import RateLimiter

async def _test_retry_success():
    policy = RetryPolicy(max_attempts=3, backoff_factor=0.1)
    count = 0
    async def fail_then_win():
        nonlocal count
        count += 1
        if count < 2:
            raise Exception("fail")
        return "win"
    res = await policy.execute(fail_then_win)
    assert res == "win"
    assert count == 2

async def _test_retry_fail():
    policy = RetryPolicy(max_attempts=2, backoff_factor=0.1)
    async def always_fail():
        raise Exception("fail")
    with pytest.raises(Exception):
        await policy.execute(always_fail)

async def _test_rate_limiter():
    limiter = RateLimiter(requests_per_minute=60)
    import time
    start = time.monotonic()
    await limiter.wait_if_needed("p1")
    await limiter.wait_if_needed("p1")
    end = time.monotonic()
    assert end - start >= 1.0

def test_retry_success():
    asyncio.run(_test_retry_success())

def test_retry_fail():
    asyncio.run(_test_retry_fail())

def test_rate_limiter():
    asyncio.run(_test_rate_limiter())
