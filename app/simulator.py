"""Built-in microservices traffic simulator with live outage injection controls."""

import asyncio
from datetime import datetime, timedelta, timezone
import logging
import random
from typing import Any
import uuid

from sqlalchemy import func, select

from app.config import Settings
from app.database import session_scope
from app.models import LogEvent
from app.queue import IngestionQueue
from app.worker import process_event_batch

logger = logging.getLogger("pulseops.simulator")

SERVICE_CATALOG: dict[str, list[tuple[str, str, float]]] = {
    "payments-api": [
        ("POST", "/api/v2/charges", 115.0),
        ("POST", "/api/v2/refunds", 140.0),
        ("GET", "/api/v2/invoices/{id}", 65.0),
    ],
    "orders-api": [
        ("POST", "/api/v1/orders", 95.0),
        ("GET", "/api/v1/orders/{id}", 52.0),
        ("PATCH", "/api/v1/orders/{id}/status", 78.0),
    ],
    "auth-service": [
        ("POST", "/oauth/token", 48.0),
        ("POST", "/api/v1/sessions/verify", 28.0),
    ],
    "search-service": [
        ("GET", "/api/v1/search", 88.0),
        ("GET", "/api/v1/recommendations", 130.0),
    ],
    "notification-worker": [
        ("POST", "/internal/dispatch/email", 110.0),
        ("POST", "/internal/dispatch/webhook", 160.0),
    ],
}

OUTAGE_DEFAULTS = {
    "db_slowdown": "orders-api",
    "spike_500": "payments-api",
    "memory_leak": "search-service",
}


def _build_event(
    *,
    service: str | None = None,
    outage_type: str = "healthy",
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    ts = timestamp or datetime.now(timezone.utc)
    if service not in SERVICE_CATALOG:
        service = random.choice(list(SERVICE_CATALOG.keys()))
    method, ep_template, base_ms = random.choice(SERVICE_CATALOG[service])
    req_id = uuid.uuid4().hex[:8]
    endpoint = ep_template.replace("{id}", str(random.randint(1000, 99999)))
    trace_id = f"tr-{uuid.uuid4().hex[:16]}"
    latency = max(12.0, random.gauss(base_ms, base_ms * 0.22))
    status_code = 200 if method == "GET" else random.choice([200, 200, 201])
    level = "INFO"
    message = f"{method} {endpoint} completed in {latency:.0f}ms"
    stack_trace = None

    if outage_type == "healthy":
        # Tiny realistic baseline error rate (~1.5%)
        if random.random() < 0.015:
            status_code = 502
            level = "WARNING"
            latency *= 1.8
            message = f"Transient upstream timeout on {endpoint} (req={req_id})"
        elif random.random() < 0.03:
            status_code = random.choice([400, 404, 422])
            level = "WARNING"
            message = f"Client validation error on {endpoint} (user={random.randint(100,9999)})"

    elif outage_type == "db_slowdown":
        latency = random.uniform(950.0, 3200.0)
        if random.random() < 0.55:
            status_code = random.choice([504, 503])
            level = "ERROR"
            pool_wait = random.randint(850, 2900)
            message = (
                f"Database connection pool exhausted after {pool_wait}ms "
                f"for order_id={random.randint(10000,99999)} host=10.0.4.{random.randint(1,20)}:5432"
            )
            stack_trace = (
                "Traceback (most recent call last):\n"
                '  File "/srv/app/db/pool.py", line 142, in acquire_connection\n'
                "    return await self._pool.acquire(timeout=self.timeout_s)\n"
                '  File "/srv/app/repositories/orders.py", line 87, in fetch_order\n'
                "    conn = await db_pool.acquire_connection()\n"
                f"TimeoutError: connection pool exhausted (wait={pool_wait}ms, conn_id={uuid.uuid4()})"
            )
        else:
            status_code = 200
            level = "WARNING"
            message = f"Slow SQL query lock timeout warning ({latency:.0f}ms) on {endpoint}"

    elif outage_type == "spike_500":
        latency = random.uniform(180.0, 920.0)
        if random.random() < 0.78:
            status_code = 500
            level = "ERROR"
            customer_id = uuid.uuid4()
            message = (
                f"Unhandled KeyError 'stripe_intent_id' charging customer={customer_id} "
                f"amount={random.randint(10, 950)}.00 on {endpoint}"
            )
            stack_trace = (
                "Traceback (most recent call last):\n"
                '  File "/srv/app/api/charges.py", line 64, in create_charge\n'
                "    result = gateway.authorize(payload)\n"
                '  File "/srv/app/services/billing.py", line 219, in authorize\n'
                "    intent_id = response['data']['stripe_intent_id']\n"
                f"KeyError: 'stripe_intent_id' (req_id={req_id}, customer={customer_id})"
            )
        else:
            status_code = 502
            level = "ERROR"
            message = f"Payment gateway returned malformed response (trace={trace_id})"

    elif outage_type == "memory_leak":
        latency = random.uniform(750.0, 2600.0)
        rss_mb = random.randint(3650, 4080)
        if random.random() < 0.50:
            status_code = 503
            level = "CRITICAL"
            message = (
                f"MemoryError: OOM worker GC pause ({rss_mb}MB / 4096MB limit) "
                f"handling query_id={uuid.uuid4()}"
            )
            stack_trace = (
                "Traceback (most recent call last):\n"
                '  File "/srv/app/search/indexer.py", line 312, in build_embedding_batch\n'
                "    matrix = np.concatenate(self._cache_buffers, axis=0)\n"
                f"MemoryError: Unable to allocate 512.0 MiB at 0x{random.randint(0x100000, 0xFFFFFF):x}"
            )
        else:
            status_code = 200
            level = "WARNING"
            message = f"High heap usage warning ({rss_mb}MB RSS, GC pause {latency:.0f}ms)"

    return {
        "timestamp": ts.isoformat(),
        "service": service,
        "endpoint": endpoint,
        "method": method,
        "status_code": status_code,
        "latency_ms": round(latency, 1),
        "level": level,
        "message": message,
        "stack_trace": stack_trace,
        "trace_id": trace_id,
        "metadata": {"env": "demo", "region": random.choice(["us-east-1", "eu-west-1", "ap-south-1"])},
    }


class TrafficSimulator:
    """Continuously pushes realistic telemetry into the ingestion queue."""

    def __init__(self, queue: IngestionQueue, settings: Settings) -> None:
        self.queue = queue
        self.settings = settings
        self._task: asyncio.Task | None = None
        self._stop_event = asyncio.Event()
        self._active_outages: dict[str, dict[str, Any]] = {}

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def active_outages(self) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        expired = [k for k, v in self._active_outages.items() if v["expires_at"] <= now]
        for k in expired:
            del self._active_outages[k]
        return [
            {
                "service": svc,
                "outage_type": info["outage_type"],
                "remaining_seconds": max(0, int((info["expires_at"] - now).total_seconds())),
            }
            for svc, info in self._active_outages.items()
        ]

    def trigger_outage(
        self, outage_type: str, service: str | None = None, duration_seconds: int = 60
    ) -> dict[str, Any]:
        target_svc = service or OUTAGE_DEFAULTS.get(outage_type, "payments-api")
        if target_svc not in SERVICE_CATALOG:
            target_svc = OUTAGE_DEFAULTS.get(outage_type, "payments-api")
        expires = datetime.now(timezone.utc) + timedelta(seconds=duration_seconds)
        self._active_outages[target_svc] = {
            "outage_type": outage_type,
            "expires_at": expires,
        }
        return {
            "service": target_svc,
            "outage_type": outage_type,
            "duration_seconds": duration_seconds,
            "expires_at": expires.isoformat(),
        }

    def clear_outages(self) -> int:
        count = len(self._active_outages)
        self._active_outages.clear()
        return count

    async def inject_burst(
        self, count: int = 40, outage_type: str = "spike_500", service: str | None = None
    ) -> int:
        target = service or OUTAGE_DEFAULTS.get(outage_type, "payments-api")
        events = [_build_event(service=target, outage_type=outage_type) for _ in range(count)]
        return await self.queue.enqueue_many(events)

    async def seed_baseline_if_empty(self) -> int:
        """Populate realistic historical baseline data so the dashboard is alive immediately."""
        with session_scope() as db:
            existing = db.scalar(select(func.count(LogEvent.id))) or 0
        if existing >= 60:
            return 0

        now = datetime.now(timezone.utc)
        seed_events: list[dict[str, Any]] = []
        services = list(SERVICE_CATALOG.keys())
        # 5 minutes of healthy baseline traffic
        for i in range(180):
            ts = now - timedelta(seconds=300 - i * 1.55)
            seed_events.append(_build_event(service=services[i % len(services)], outage_type="healthy", timestamp=ts))

        # Add one realistic past error cluster (8 duplicates -> 1 incident!) to show noise reduction immediately
        for j in range(8):
            ts = now - timedelta(seconds=95 - j * 3)
            seed_events.append(_build_event(service="payments-api", outage_type="spike_500", timestamp=ts))

        stats = await process_event_batch(seed_events, self.settings, run_anomaly_check=True)
        logger.info("Seeded %d historical baseline events (%d incidents).", stats["persisted"], stats["incidents_touched"])
        return stats["persisted"]

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run(), name="pulseops-simulator")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _run(self) -> None:
        logger.info("Traffic simulator running (interval=%dms)", self.settings.simulator_interval_ms)
        interval_s = max(0.15, self.settings.simulator_interval_ms / 1000.0)
        while not self._stop_event.is_set():
            try:
                active = {o["service"]: o["outage_type"] for o in self.active_outages()}
                batch = []
                # Generate 2-4 events per tick
                for _ in range(random.randint(2, 4)):
                    svc = random.choice(list(SERVICE_CATALOG.keys()))
                    batch.append(_build_event(service=svc, outage_type=active.get(svc, "healthy")))
                # Amplify active outages so spikes register clearly within seconds
                for svc, otype in active.items():
                    for _ in range(3):
                        batch.append(_build_event(service=svc, outage_type=otype))
                await self.queue.enqueue_many(batch)
                await asyncio.sleep(interval_s)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Simulator tick error: %s", exc)
                await asyncio.sleep(1.0)
