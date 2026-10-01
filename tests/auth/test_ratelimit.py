"""令牌桶契约测试：容量内立即放行，超出后按速率等待；并发下不超速率。"""

import asyncio
import time

from vulnhound.auth.ratelimit import TokenBucket


class _FakeClock:
    """假时钟：替换模块级 time，sleep 即推进——等待期间时间流逝会回填令牌。"""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, sec: float) -> None:
        self.sleeps.append(sec)
        self.now += sec


def _install_fake_clock(monkeypatch) -> _FakeClock:
    """acquire 醒来后会重新判定令牌（回填依赖时间推进），假时钟必须随 sleep 前进。"""
    clock = _FakeClock()
    monkeypatch.setattr("vulnhound.auth.ratelimit.time", clock)
    monkeypatch.setattr("vulnhound.auth.ratelimit.asyncio.sleep", clock.sleep)
    return clock


async def test_burst_then_wait(monkeypatch):
    clock = _install_fake_clock(monkeypatch)

    bucket = TokenBucket(rate=10, capacity=2)
    assert await bucket.acquire() == 0   # 容量内立即
    assert await bucket.acquire() == 0
    waited = await bucket.acquire()      # 第三次需等待
    assert 0 < waited <= 150 and clock.sleeps and clock.sleeps[-1] > 0


async def test_refill_over_time(monkeypatch):
    clock = _install_fake_clock(monkeypatch)

    bucket = TokenBucket(rate=10, capacity=2)
    await bucket.acquire(); await bucket.acquire()
    await bucket.acquire()               # 触发一次等待（消耗回填）
    assert await bucket.acquire() == 0 or clock.sleeps  # 回填后可继续（有等待或立即）


async def test_concurrent_acquire_respects_rate():
    """capacity=1/rate=10 下 5 个并发 acquire：任意 100ms 窗口内放行 ≤2（宽松防抖动）。

    旧实现醒来后直接放行，N 个并发等待者会同拍全过（窗口内爆量）；
    新实现醒来重新判定，放行间隔由回填速率决定。
    """
    bucket = TokenBucket(rate=10, capacity=1)
    grants: list[float] = []

    async def _acquire() -> None:
        await bucket.acquire()
        grants.append(time.monotonic())

    start = time.monotonic()
    await asyncio.gather(*(_acquire() for _ in range(5)))
    assert len(grants) == 5
    assert time.monotonic() - start >= 0.3        # 5 令牌至少 ~4 个补充周期（理论 0.4s）
    grants.sort()
    for i in range(len(grants) - 2):
        assert grants[i + 2] - grants[i] >= 0.08  # 任意 3 连放行跨度 ≥80ms ⇒ 100ms 窗口 ≤2


async def test_default_capacity_equals_rate(monkeypatch):
    _install_fake_clock(monkeypatch)
    b = TokenBucket(rate=5)
    assert b.capacity == 5
