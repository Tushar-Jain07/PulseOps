"""Async ingestion queue abstraction: Redis list backend with in-process fallback."""

import asyncio
import json
import logging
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
    """Zero-dependency high-throughput asyncio.Queue for local dev and tests."""

    backend_name = "memory"

    def __init__(self, max_size: int = 10000) -> None:
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=max_size)

    async def enqueue_many(self, events: list[dict[str, Any]]) -> int:
        for ev in events:
            if self._queue.full():
                # Backpressure protection: drop oldest item instead of stalling API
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
        except asyncio.TimeoutError:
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
    """Redis-backed queue using RPUSH / LPOP pipeline for distributed deployments."""

    backend_name = "redis"

    def __init__(self, redis_url: str, key: str = "pulseops:ingest:queue") -> None:
        import redis.asyncio as aioredis

        self._client = aioredis.from_url(redis_url, decode_responses=True)
        self._key = key

    async def ping(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception as exc:
            logger.warning("Redis ping failed (%s); falling back to memory queue.", exc)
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


async def create_ingestion_queue(
    redis_url: str, redis_key: str, max_size: int
) -> IngestionQueue:
    """Create a Redis queue when configured and reachable, else fallback to memory."""
    if redis_url:
        try:
            rq = RedisListQueue(redis_url=redis_url, key=redis_key)
            if await rq.ping():
                logger.info("Using Redis ingestion queue (%s)", redis_url)
                return rq
        except Exception as exc:
            logger.warning("Redis queue unavailable (%s); using AsyncMemoryQueue.", exc)
    logger.info("Using in-process AsyncMemoryQueue (max_size=%d)", max_size)
    return AsyncMemoryQueue(max_size=max_size)
