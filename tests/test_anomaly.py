"""Tests for hybrid statistical + Isolation Forest anomaly detection."""

from datetime import datetime, timedelta, timezone

from app.anomaly import MetricSample, detect_service_anomalies


def _make_samples(
    service: str, count: int, latency_ms: float, status_code: int = 200, level: str = "INFO"
) -> list[MetricSample]:
    now = datetime.now(timezone.utc)
    return [
        MetricSample(
            timestamp=now - timedelta(seconds=i),
            service=service,
            latency_ms=latency_ms + (i % 7) * 3.0,
            status_code=status_code,
            level=level,
        )
        for i in range(count)
    ]


def test_healthy_traffic_triggers_no_anomalies():
    baseline = _make_samples("auth-service", 60, latency_ms=55.0)
    recent = _make_samples("auth-service", 25, latency_ms=60.0)
    findings = detect_service_anomalies(recent, baseline, min_events=10)
    assert findings == []


def test_error_spike_detected_by_threshold():
    baseline = _make_samples("payments-api", 50, latency_ms=90.0, status_code=200)
    recent = _make_samples("payments-api", 10, latency_ms=110.0, status_code=200) + _make_samples(
        "payments-api", 10, latency_ms=260.0, status_code=500, level="ERROR"
    )
    findings = detect_service_anomalies(recent, baseline, error_rate_threshold=0.12, min_events=10)
    assert any(f.metric_name == "error_rate" and f.detector == "threshold" for f in findings)


def test_latency_spike_detected_by_zscore():
    baseline = _make_samples("orders-api", 60, latency_ms=70.0, status_code=200)
    recent = _make_samples("orders-api", 20, latency_ms=1450.0, status_code=200)
    findings = detect_service_anomalies(recent, baseline, min_events=10, zscore_threshold=2.5)
    assert any(f.metric_name == "latency_p95_ms" for f in findings)
