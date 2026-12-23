"""Resilience & chaos tests covering all 8 requested real-world production scenarios."""

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from app.config import Settings
from app.database import session_scope
from app.main import create_app
from app.models import LogEvent
from app.queue import AsyncMemoryQueue, create_ingestion_queue
from app.rca import EvidenceLog, generate_grounded_rca
from app.worker import IngestionWorker


def _wait_for_processed(client, min_total: int, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    ov = {}
    while time.monotonic() < deadline:
        ov = client.get("/api/v1/overview").json()
        if ov["processed_total"] >= min_total:
            return ov
        time.sleep(0.08)
    return ov


def test_scenario_1_two_apps_sending_simultaneously(tmp_path: Path):
    """Two independent apps with separate API keys ship telemetry concurrently."""
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 's1.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        require_ingest_api_key=True,
        auth_enabled=True,
        admin_username="admin",
        admin_password="StrongAdminPassword1!",
        session_secret="sec-s1",
        worker_flush_interval_ms=60,
        worker_batch_size=100,
    )
    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "StrongAdminPassword1!"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        key_a = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={
                "name": "app-a-key",
                "app_name": "storefront",
                "scopes": ["ingest"],
                "allowed_services": ["checkout-api"],
            },
        ).json()["api_key"]
        key_b = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={
                "name": "app-b-key",
                "app_name": "analytics-platform",
                "scopes": ["ingest"],
                "allowed_services": ["events-api"],
            },
        ).json()["api_key"]

        async def _send_concurrent():
            from concurrent.futures import ThreadPoolExecutor

            def send_app(key, svc, n):
                for i in range(n):
                    r = tc.post(
                        "/api/v1/ingest",
                        headers={"X-API-Key": key},
                        json={
                            "service": svc,
                            "endpoint": f"/v1/{svc}/op",
                            "status_code": 200 if i % 5 else 500,
                            "latency_ms": 40.0 + i,
                            "level": "INFO" if i % 5 else "ERROR",
                            "message": f"event {i} from {svc}",
                        },
                    )
                    assert r.status_code == 202

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(send_app, key_a, "checkout-api", 25)
                f2 = pool.submit(send_app, key_b, "events-api", 25)
                f1.result()
                f2.result()

        asyncio.run(_send_concurrent())

        # Wait via admin header
        deadline = time.monotonic() + 8.0
        ov = {}
        while time.monotonic() < deadline:
            ov = tc.get("/api/v1/overview", headers=hdr).json()
            if ov["processed_total"] >= 50:
                break
            time.sleep(0.08)

        assert ov["total_events"] == 50
        svcs = {s["name"]: s for s in tc.get("/api/v1/services", headers=hdr).json()}
        assert svcs["checkout-api"]["app_name"] == "storefront"
        assert svcs["checkout-api"]["event_count"] == 25
        assert svcs["events-api"]["app_name"] == "analytics-platform"
        assert svcs["events-api"]["event_count"] == 25


def test_scenario_2_unauthorized_app_rejected(tmp_path: Path):
    """Missing, bogus, wrong-scope, and wrong-service API keys are all blocked."""
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 's2.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        require_ingest_api_key=True,
        auth_enabled=True,
        admin_username="admin",
        admin_password="StrongAdminPassword1!",
        session_secret="sec-s2",
    )
    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        payload = {"service": "orders-api", "endpoint": "/x", "status_code": 200, "latency_ms": 12.0}
        assert tc.post("/api/v1/ingest", json=payload).status_code == 401
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": "po_live_invalid"}, json=payload).status_code == 401

        tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "StrongAdminPassword1!"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        read_only_key = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={"name": "ro", "app_name": "dash", "scopes": ["read"]},
        ).json()["api_key"]
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": read_only_key}, json=payload).status_code == 403

        scoped_key = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={"name": "other", "app_name": "other", "scopes": ["ingest"], "allowed_services": ["search-api"]},
        ).json()["api_key"]
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": scoped_key}, json=payload).status_code == 403


async def test_scenario_3_redis_unavailable_falls_back_gracefully():
    """When Redis is unreachable at startup, platform seamlessly falls back to AsyncMemoryQueue."""
    q = await create_ingestion_queue(
        redis_url="redis://127.0.0.1:1/0",
        redis_key="pulseops:test",
        max_size=500,
    )
    assert q.backend_name == "memory"
    depth = await q.enqueue_many([{"service": "s", "status_code": 200, "latency_ms": 5.0}])
    assert depth == 1
    batch = await q.dequeue_batch(10, 0.2)
    assert len(batch) == 1


async def test_scenario_4_worker_unexpectedly_stops_and_recovers(tmp_path: Path):
    """When worker stops mid-flight, queued events stay buffered and drain once restarted."""
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 's4.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        worker_flush_interval_ms=60,
    )
    from app.database import configure_database, get_engine, init_db

    configure_database(cfg.database_url)
    init_db()
    try:
        q = AsyncMemoryQueue(max_size=500)
        worker = IngestionWorker(q, cfg)
        worker.start()
        # Simulate sudden worker stop
        await worker.stop()
        assert worker._task is None

        # Events arriving while worker is down remain safely queued
        await q.enqueue_many(
            [
                {
                    "service": "resilient-api",
                    "endpoint": "/ping",
                    "status_code": 200,
                    "latency_ms": 10.0,
                    "level": "INFO",
                    "message": f"buffered-{i}",
                }
                for i in range(15)
            ]
        )
        assert await q.depth() == 15

        # Restart worker and verify it drains everything
        worker.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and worker.processed_total < 15:
            await asyncio.sleep(0.05)
        await worker.stop()
        assert worker.processed_total == 15
        assert await q.depth() == 0
    finally:
        get_engine().dispose()


def test_scenario_5_thousands_of_duplicate_errors(client):
    """2,000 duplicate stack traces arriving together collapse into 1 incident (~99.95% reduction)."""
    for start in range(0, 2000, 500):
        batch = [
            {
                "service": "payments-api",
                "endpoint": "/api/v2/charges",
                "method": "POST",
                "status_code": 500,
                "latency_ms": 380.0,
                "level": "ERROR",
                "message": f"Unhandled KeyError charging customer_id={i} req_id=r{i}",
                "stack_trace": (
                    "Traceback (most recent call last):\n"
                    '  File "/srv/app/services/billing.py", line 219, in authorize\n'
                    f"KeyError: 'stripe_intent_id' (req={i})"
                ),
            }
            for i in range(start, start + 500)
        ]
        r = client.post("/api/v1/ingest/batch", json={"events": batch})
        assert r.status_code == 202

    ov = _wait_for_processed(client, 2000, timeout_s=15.0)
    assert ov["total_events"] == 2000
    assert ov["noise_reduction_pct"] >= 99.5

    clusters = [i for i in client.get("/api/v1/incidents").json() if i["kind"] == "error_cluster"]
    assert len(clusters) == 1
    assert clusters[0]["occurrence_count"] == 2000


def test_scenario_6_old_telemetry_auto_deleted_by_worker(tmp_path: Path):
    """Worker's automatic retention loop deletes expired rows without manual API call."""
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 's6.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        retention_days=7,
        worker_flush_interval_ms=60,
    )
    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        now = datetime.now(timezone.utc)
        with session_scope() as db:
            db.add(
                LogEvent(
                    timestamp=now - timedelta(days=30),
                    service="old-svc",
                    endpoint="/old",
                    status_code=200,
                    latency_ms=10.0,
                    level="INFO",
                )
            )
            db.add(
                LogEvent(
                    timestamp=now,
                    service="new-svc",
                    endpoint="/new",
                    status_code=200,
                    latency_ms=10.0,
                    level="INFO",
                )
            )
        # Simulate retention cleanup interval elapsing, then invoke worker's auto-prune hook
        from app.models import RetentionPolicy

        with session_scope() as db:
            pol = db.get(RetentionPolicy, 1)
            if pol is not None:
                pol.last_pruned_at = now - timedelta(hours=2)
        app.state.worker._last_retention_check = 0.0
        app.state.worker._maybe_prune_retention(1000.0)

        logs = tc.get("/api/v1/logs").json()
        assert len(logs) == 1
        assert logs[0]["service"] == "new-svc"


def test_scenario_7_multiple_simultaneous_incidents(client):
    """Three distinct outages across three services open separate incidents simultaneously."""
    events = []
    for i in range(15):
        events.append(
            {
                "service": "orders-api",
                "endpoint": "/api/v1/orders",
                "status_code": 504,
                "latency_ms": 2200.0,
                "level": "ERROR",
                "message": f"Database connection pool exhausted order_id={i}",
                "stack_trace": 'Traceback:\n  File "/srv/db/pool.py", line 10, in acquire\nTimeoutError: pool exhausted',
            }
        )
        events.append(
            {
                "service": "payments-api",
                "endpoint": "/api/v2/charges",
                "status_code": 500,
                "latency_ms": 450.0,
                "level": "ERROR",
                "message": f"Unhandled KeyError req_id={i}",
                "stack_trace": 'Traceback:\n  File "/srv/billing.py", line 22, in charge\nKeyError: "intent"',
            }
        )
        events.append(
            {
                "service": "search-service",
                "endpoint": "/api/v1/search",
                "status_code": 503,
                "latency_ms": 1900.0,
                "level": "CRITICAL",
                "message": f"MemoryError: OOM worker GC pause query_id={i}",
                "stack_trace": 'Traceback:\n  File "/srv/search.py", line 90, in index\nMemoryError: OOM',
            }
        )
    assert client.post("/api/v1/ingest/batch", json={"events": events}).status_code == 202
    _wait_for_processed(client, 45, timeout_s=8.0)

    clusters = [i for i in client.get("/api/v1/incidents?status=open").json() if i["kind"] == "error_cluster"]
    services = {i["service"] for i in clusters}
    assert {"orders-api", "payments-api", "search-service"}.issubset(services)
    assert len(clusters) == 3


async def test_scenario_8_llm_hallucinated_or_invalid_rca_handled():
    """Verify behavior when an LLM returns hallucinated log IDs or malformed JSON."""
    evidence = [
        EvidenceLog(
            id=42,
            timestamp="2026-12-23T10:00:00+00:00",
            service="orders-api",
            endpoint="/api/v1/orders",
            status_code=504,
            latency_ms=2100.0,
            level="ERROR",
            message="Database connection pool exhausted",
            stack_trace='File "/srv/db/pool.py", line 10, in acquire\nTimeoutError: pool exhausted',
        )
    ]

    # Case A: LLM cites a fake/hallucinated log ID [log#999999]
    fake_hallucinated = MagicMock()
    fake_hallucinated.raise_for_status = MagicMock()
    fake_hallucinated.json.return_value = {
        "choices": [
            {
                "message": {
                    "content": json.dumps(
                        {
                            "summary": "Redis crashed on node-99 [log#999999].",
                            "root_cause_hypothesis": "Invented root cause referencing fake log.",
                            "recommended_actions": ["Restart imaginary cluster"],
                        }
                    )
                }
            }
        ]
    }
    mock_client_a = AsyncMock()
    mock_client_a.__aenter__.return_value = mock_client_a
    mock_client_a.post = AsyncMock(return_value=fake_hallucinated)

    with patch("app.rca.httpx.AsyncClient", return_value=mock_client_a):
        res_a = await generate_grounded_rca(
            incident_id=1,
            service="orders-api",
            title="orders-api TimeoutError",
            events=evidence,
            openai_api_key="sk-fake",
        )

    # Case B: LLM returns malformed non-JSON
    fake_bad_json = MagicMock()
    fake_bad_json.raise_for_status = MagicMock()
    fake_bad_json.json.return_value = {
        "choices": [{"message": {"content": "NOT VALID JSON AT ALL!!!"}}]
    }
    mock_client_b = AsyncMock()
    mock_client_b.__aenter__.return_value = mock_client_b
    mock_client_b.post = AsyncMock(return_value=fake_bad_json)

    with patch("app.rca.httpx.AsyncClient", return_value=mock_client_b):
        res_b = await generate_grounded_rca(
            incident_id=1,
            service="orders-api",
            title="orders-api TimeoutError",
            events=evidence,
            openai_api_key="sk-fake",
        )

    # Malformed JSON cleanly falls back to local-evidence
    assert res_b["source"] == "local-evidence"
    assert "[log#42]" in res_b["summary"]

    # Check whether hallucinated citation [log#999999] was rejected/filtered!
    assert "999999" not in res_a["summary"], (
        f"HALLUCINATION LEAKED: LLM fake citation [log#999999] remained in summary: {res_a['summary']}"
    )
    assert "[log#42]" in res_a["summary"]
