"""per-target 令牌桶限速：容量内立即放行，超出按速率异步等待。"""

import asyncio
import time


class TokenBucket:
    """经典令牌桶。tokens 惰性回填；acquire 不足则 sleep 后回循环头重新判定扣减。"""

    def __init__(self, rate: float, capacity: int | None = None):
        self.rate = rate
        self.capacity = float(capacity if capacity is not None else int(rate))
        self._tokens = self.capacity
        self._last = time.monotonic()

    async def acquire(self) -> int:
        """获取一个令牌，返回等待的毫秒数（0=立即）。"""
        total_wait = 0.0
        while True:
            now = time.monotonic()
            self._tokens = min(
                self.capacity, self._tokens + (now - self._last) * self.rate
            )
            self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return int(total_wait * 1000)
            wait = (1 - self._tokens) / self.rate
            await asyncio.sleep(wait)
            total_wait += wait
            # 醒来后回到循环头重新判定扣减：并发等待者不会同拍全放行，
            # 等待期间流逝的时间会回填令牌，再轮到谁由下一次判定决定。

    def retry_after_ms(self) -> int:
        """非阻塞探测：立即取一个令牌需等待的毫秒数（0=桶里有令牌）。"""
        now = time.monotonic()
        tokens = min(self.capacity, self._tokens + (now - self._last) * self.rate)
        if tokens >= 1:
            return 0
        return int((1 - tokens) / self.rate * 1000)
