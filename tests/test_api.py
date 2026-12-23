"""End-to-end API tests: ingest -> async worker -> clustering -> RCA -> resolve -> simulator."""

import time


def _wait_for_processed(client, target_count: int, timeout_s: float = 4.0) -> dict:
    deadline = time.monotonic() + timeout_s
    overview = {}
    while time.monotonic() < deadline:
        overview = client.get("/api/v1/overview").json()
        if overview["processed_total"] >= target_count:
            return overview
        time.sleep(0.08)
    return overview


def test_health_and_ready_and_metrics(client):
    assert client.get("/health").json()["status"] == "ok"
    ready = client.get("/ready").json()
    assert ready["ready"] is True
    assert ready["database"] == "ok"
    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "pulseops_events_total" in metrics_resp.text


def test_dashboard_html_served_without_login(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "PulseOps" in resp.text
    assert "X-Request-ID" in resp.headers
    assert "X-Process-Time-Ms" in resp.headers


def test_batch_ingest_clusters_duplicates_and_supports_resolve(client):
    # 12 duplicate error events should collapse into 1 clustered incident (~91.7% noise reduction)
    events = [
        {
            "service": "payments-api",
            "endpoint": "/api/v2/charges",
            "method": "POST",
            "status_code": 500,
            "latency_ms": 420.0 + i,
            "level": "ERROR",
            "message": f"Unhandled KeyError charging customer_id={1000 + i}",
            "stack_trace": (
                "Traceback (most recent call last):\n"
                '  File "/srv/app/services/billing.py", line 219, in authorize\n'
                f"KeyError: 'stripe_intent_id' (req={i})"
            ),
        }
        for i in range(12)
    ]
    ingest = client.post("/api/v1/ingest/batch", json={"events": events})
    assert ingest.status_code == 202
    assert ingest.json()["accepted"] == 12

    overview = _wait_for_processed(client, 12)
    assert overview["total_events"] == 12
    assert overview["noise_reduction_pct"] >= 90.0

    incidents = client.get("/api/v1/incidents?status=open").json()
    error_clusters = [inc for inc in incidents if inc["kind"] == "error_cluster"]
    assert len(error_clusters) == 1
    inc = error_clusters[0]
    assert inc["occurrence_count"] == 12

    rca = client.get(f"/api/v1/incidents/{inc['id']}/rca").json()
    assert len(rca["citations"]) >= 1
    assert rca["confidence"] >= 0.7

    acked = client.post(f"/api/v1/incidents/{inc['id']}/ack").json()
    assert acked["status"] == "acknowledged"

    resolved = client.post(f"/api/v1/incidents/{inc['id']}/resolve").json()
    assert resolved["status"] == "resolved"

    alerts = client.get("/api/v1/alerts").json()
    assert len(alerts) >= 1


def test_simulator_outage_controls_and_test_alert(client):
    trig = client.post(
        "/api/v1/simulator/outage",
        json={"outage_type": "db_slowdown", "duration_seconds": 30},
    )
    assert trig.status_code == 200
    assert trig.json()["service"] == "orders-api"

    status = client.get("/api/v1/simulator/status").json()
    assert len(status["active_outages"]) == 1

    cleared = client.post("/api/v1/simulator/clear").json()
    assert cleared["cleared_count"] == 1

    test_alert = client.post("/api/v1/alerts/test")
    assert test_alert.status_code == 200
    assert test_alert.json()["title"] == "PulseOps Alert Channel Test"
