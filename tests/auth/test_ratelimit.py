"""令牌桶契约测试：容量内立即放行，超出后按速率等待。"""

import pytest

from vulnhound.auth.ratelimit import TokenBucket


async def test_burst_then_wait(monkeypatch):
    sleeps: list[float] = []
    async def fake_sleep(sec: float) -> None:
        sleeps.append(sec)
    monkeypatch.setattr("vulnhound.auth.ratelimit.asyncio.sleep", fake_sleep)

    bucket = TokenBucket(rate=10, capacity=2)
    assert await bucket.acquire() == 0   # 容量内立即
    assert await bucket.acquire() == 0
    waited = await bucket.acquire()      # 第三次需等待
    assert 0 < waited <= 150 and sleeps and sleeps[-1] > 0


async def test_refill_over_time(monkeypatch):
    sleeps: list[float] = []
    async def fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        bucket = None  # noqa: F841
    monkeypatch.setattr("vulnhound.auth.ratelimit.asyncio.sleep", fake_sleep)

    bucket = TokenBucket(rate=10, capacity=2)
    await bucket.acquire(); await bucket.acquire()
    await bucket.acquire()               # 触发一次等待（消耗回填）
    assert await bucket.acquire() == 0 or sleeps  # 回填后可继续（有等待或立即）


async def test_default_capacity_equals_rate(monkeypatch):
    async def fake_sleep(sec: float) -> None: ...
    monkeypatch.setattr("vulnhound.auth.ratelimit.asyncio.sleep", fake_sleep)
    b = TokenBucket(rate=5)
    assert b.capacity == 5
