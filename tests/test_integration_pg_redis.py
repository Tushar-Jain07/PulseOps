"""End-to-end PostgreSQL + Redis integration tests (run automatically in GitHub Actions CI)."""

import os
import time

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

PG_URL = os.getenv("INTEGRATION_DATABASE_URL", "")
REDIS_URL = os.getenv("INTEGRATION_REDIS_URL", "")

pytestmark = pytest.mark.skipif(
    not (PG_URL and REDIS_URL),
    reason="Set INTEGRATION_DATABASE_URL and INTEGRATION_REDIS_URL to run Postgres+Redis integration tests.",
)


def test_postgres_and_redis_end_to_end_pipeline():
    cfg = Settings(
        database_url=PG_URL,
        redis_url=REDIS_URL,
        redis_queue_key="pulseops:ci:test:queue",
        enable_simulator=False,
        seed_historical_events=False,
        worker_flush_interval_ms=80,
        worker_batch_size=50,
        encryption_key="ci-primary-key,ci-old-key",
    )
    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        ready = tc.get("/ready").json()
        assert ready["ready"] is True
        assert ready["database"] == "ok"
        assert ready["queue_backend"] == "redis"

        events = [
            {
                "service": "pg-redis-svc",
                "app_name": "ci-app",
                "environment": "ci",
                "endpoint": "/api/ci",
                "status_code": 500 if i < 5 else 200,
                "latency_ms": 120.0 + i,
                "level": "ERROR" if i < 5 else "INFO",
                "message": f"ci error {i}" if i < 5 else "ci ok",
                "stack_trace": (
                    'Traceback:\n  File "/srv/ci.py", line 10, in run\nRuntimeError: ci boom'
                    if i < 5
                    else None
                ),
            }
            for i in range(10)
        ]
        res = tc.post("/api/v1/ingest/batch", json={"events": events})
        assert res.status_code == 202
        assert res.json()["queue_backend"] == "redis"

        deadline = time.monotonic() + 8.0
        ov = {}
        while time.monotonic() < deadline:
            ov = tc.get("/api/v1/overview?service=pg-redis-svc").json()
            if ov["processed_total"] >= 10:
                break
            time.sleep(0.1)

        assert ov["total_events"] == 10
        assert ov["total_error_events"] == 5
        assert ov["noise_reduction_pct"] >= 75.0

        svcs = tc.get("/api/v1/services").json()
        assert any(s["name"] == "pg-redis-svc" and s["app_name"] == "ci-app" for s in svcs)
