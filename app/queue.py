"""Async ingestion queue with Redis primary backend, mid-runtime failover & auto-reconnect."""

import asyncio
import json
import logging
import time
from abc import ABC, abstractmethod
from typing import Any

logger = logging.getLogger("pulseops.queue")


class IngestionQueue(ABC):
    """Queue interface decoupling fast HTTP ingestion from DB/ML worker processing."""

    backend_name: str = "memory"

    @abstractmethod
    async def enqueue_many(self, events: list[dict[str, Any]]) -> int:
        """Push serialized log events into the queue and return new queue depth."""

    @abstractmethod
    async def dequeue_batch(self, max_items: int, timeout_s: float) -> list[dict[str, Any]]:
        """Pop up to max_items events, waiting up to timeout_s for the first event."""

    @abstractmethod
    async def depth(self) -> int:
        """Return approximate number of queued events."""


class AsyncMemoryQueue(IngestionQueue):
    """Zero-dependency high-throughput asyncio.Queue for local dev, tests & failover buffer."""

    backend_name = "memory"

    def __init__(self, max_size: int = 10000) -> None:
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max_size)

    async def enqueue_many(self, events: list[dict[str, Any]]) -> int:
        for ev in events:
            if self._queue.full():
                try:
                    self._queue.get_nowait()
                    self._queue.task_done()
                except asyncio.QueueEmpty:
                    pass
            self._queue.put_nowait(ev)
        return self._queue.qsize()

    async def dequeue_batch(self, max_items: int, timeout_s: float) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        try:
            first = await asyncio.wait_for(self._queue.get(), timeout=timeout_s)
            batch.append(first)
            self._queue.task_done()
        except TimeoutError:
            return batch

        while len(batch) < max_items:
            try:
                item = self._queue.get_nowait()
                batch.append(item)
                self._queue.task_done()
            except asyncio.QueueEmpty:
                break
        return batch

    async def depth(self) -> int:
        return self._queue.qsize()


class RedisListQueue(IngestionQueue):
    """Redis-backed queue using RPUSH / BLPOP + LPOP pipeline for distributed deployments."""

    backend_name = "redis"

    def __init__(self, redis_url: str, key: str = "pulseops:ingest:queue") -> None:
        import redis.asyncio as aioredis

        self._client = aioredis.from_url(redis_url, decode_responses=True)
        self._key = key

    async def ping(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception as exc:
            logger.warning("Redis ping failed (%s).", exc)
            return False

    async def enqueue_many(self, events: list[dict[str, Any]]) -> int:
        payloads = [json.dumps(ev, default=str) for ev in events]
        pipe = self._client.pipeline(transaction=False)
        pipe.rpush(self._key, *payloads)
        pipe.llen(self._key)
        res = await pipe.execute()
        return int(res[-1])

    async def dequeue_batch(self, max_items: int, timeout_s: float) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        result = await self._client.blpop(self._key, timeout=max(1, int(round(timeout_s))))
        if not result:
            return batch
        _, raw_first = result
        batch.append(json.loads(raw_first))

        if max_items > 1:
            pipe = self._client.pipeline(transaction=False)
            for _ in range(max_items - 1):
                pipe.lpop(self._key)
            rest = await pipe.execute()
            for raw in rest:
                if raw is None:
                    break
                batch.append(json.loads(raw))
        return batch

    async def depth(self) -> int:
        return int(await self._client.llen(self._key))


class ResilientIngestionQueue(IngestionQueue):
    """Wraps Redis primary queue with mid-runtime failover to memory + automatic recovery."""

    def __init__(
        self,
        primary: RedisListQueue,
        fallback: AsyncMemoryQueue,
        *,
        reconnect_interval_s: float = 5.0,
    ) -> None:
        self._primary = primary
        self._fallback = fallback
        self._reconnect_interval_s = reconnect_interval_s
        self._degraded = False
        self._last_probe = 0.0
        self.failover_events = 0
        self.recoveries = 0

    @property
    def backend_name(self) -> str:  # type: ignore[override]
        return "redis-degraded(memory)" if self._degraded else "redis"

    async def _try_recover(self) -> bool:
        now = time.monotonic()
        if (now - self._last_probe) < self._reconnect_interval_s:
            return False
        self._last_probe = now
        if not await self._primary.ping():
            return False

        # Flush buffered fallback items back into Redis so ordering & durability resume
        buffered = await self._fallback.dequeue_batch(max_items=10000, timeout_s=0.01)
        if buffered:
            try:
                await self._primary.enqueue_many(buffered)
            except Exception as exc:
                logger.warning("Redis recovery flush failed (%s); keeping memory buffer.", exc)
                await self._fallback.enqueue_many(buffered)
                return False

        self._degraded = False
        self.recoveries += 1
        logger.info("Redis recovered; resumed primary queue (replayed %d buffered events).", len(buffered))
        return True

    async def enqueue_many(self, events: list[dict[str, Any]]) -> int:
        if self._degraded:
            await self._try_recover()
        if not self._degraded:
            try:
                return await self._primary.enqueue_many(events)
            except Exception as exc:
                self._degraded = True
                self._last_probe = time.monotonic()
                self.failover_events += 1
                logger.warning("Redis enqueue failed mid-runtime (%s); failing over to memory buffer.", exc)
        return await self._fallback.enqueue_many(events)

    async def dequeue_batch(self, max_items: int, timeout_s: float) -> list[dict[str, Any]]:
        if self._degraded:
            await self._try_recover()
        if not self._degraded:
            try:
                return await self._primary.dequeue_batch(max_items, timeout_s)
            except Exception as exc:
                self._degraded = True
                self._last_probe = time.monotonic()
                self.failover_events += 1
                logger.warning("Redis dequeue failed mid-runtime (%s); draining memory buffer.", exc)
        return await self._fallback.dequeue_batch(max_items, timeout_s)

    async def depth(self) -> int:
        mem_depth = await self._fallback.depth()
        if self._degraded:
            return mem_depth
        try:
            return await self._primary.depth() + mem_depth
        except Exception:
            self._degraded = True
            self._last_probe = time.monotonic()
            return mem_depth


async def create_ingestion_queue(
    redis_url: str, redis_key: str, max_size: int
) -> IngestionQueue:
    """Create a resilient Redis queue when configured and reachable, else AsyncMemoryQueue."""
    if redis_url:
        try:
            rq = RedisListQueue(redis_url=redis_url, key=redis_key)
            if await rq.ping():
                logger.info("Using ResilientIngestionQueue backed by Redis (%s)", redis_url)
                return ResilientIngestionQueue(primary=rq, fallback=AsyncMemoryQueue(max_size=max_size))
        except Exception as exc:
            logger.warning("Redis queue unavailable (%s); using AsyncMemoryQueue.", exc)
    logger.info("Using in-process AsyncMemoryQueue (max_size=%d)", max_size)
    return AsyncMemoryQueue(max_size=max_size)
