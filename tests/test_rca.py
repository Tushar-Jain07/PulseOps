"""Tests for grounded root-cause analysis citations and evidence matching."""

from app.rca import EvidenceLog, generate_local_rca


def test_rca_cites_real_log_ids_and_detects_db_cause():
    events = [
        EvidenceLog(
            id=101 + i,
            timestamp="2026-12-23T10:00:00+00:00",
            service="orders-api",
            endpoint="/api/v1/orders",
            status_code=504,
            latency_ms=1800.0 + i * 25,
            level="ERROR",
            message=f"Database connection pool exhausted waiting for connection {i}",
            stack_trace=(
                'Traceback (most recent call last):\n'
                '  File "/srv/app/db/pool.py", line 142, in acquire_connection\n'
                "TimeoutError: connection pool exhausted"
            ),
        )
        for i in range(6)
    ]
    report = generate_local_rca(
        incident_id=7,
        service="orders-api",
        title="orders-api: TimeoutError in pool.py:acquire_connection",
        events=events,
    )
    assert report["source"] == "local-evidence"
    assert report["confidence"] >= 0.8
    assert "connection" in report["root_cause_hypothesis"].lower()
    valid_ids = {e.id for e in events}
    cited_ids = {c["log_id"] for c in report["citations"]}
    assert cited_ids and cited_ids.issubset(valid_ids)
    assert any(f"[log#{cid}]" in report["summary"] for cid in cited_ids)
