"""Hybrid anomaly detection: rolling z-score + hard threshold + scikit-learn Isolation Forest."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging

import numpy as np
from sklearn.ensemble import IsolationForest

logger = logging.getLogger("pulseops.anomaly")


@dataclass
class MetricSample:
    timestamp: datetime
    service: str
    latency_ms: float
    status_code: int
    level: str


@dataclass
class DetectedAnomaly:
    service: str
    detector: str  # zscore | threshold | isolation_forest
    metric_name: str
    observed_value: float
    baseline_value: float
    score: float
    severity: str
    summary: str


def _is_error(sample: MetricSample) -> bool:
    return sample.status_code >= 500 or sample.level.upper() in {"ERROR", "CRITICAL"}


def detect_service_anomalies(
    recent_samples: list[MetricSample],
    baseline_samples: list[MetricSample],
    *,
    error_rate_threshold: float = 0.12,
    p95_latency_threshold_ms: float = 650.0,
    zscore_threshold: float = 2.5,
    min_events: int = 10,
    use_isolation_forest: bool = True,
) -> list[DetectedAnomaly]:
    """Analyze recent vs baseline metric samples per service and return anomalies."""
    findings: list[DetectedAnomaly] = []

    recent_by_svc: dict[str, list[MetricSample]] = {}
    baseline_by_svc: dict[str, list[MetricSample]] = {}

    for s in recent_samples:
        recent_by_svc.setdefault(s.service, []).append(s)
    for s in baseline_samples:
        baseline_by_svc.setdefault(s.service, []).append(s)

    for service, r_events in recent_by_svc.items():
        if len(r_events) < min_events:
            continue

        b_events = baseline_by_svc.get(service, [])
        r_latencies = np.array([e.latency_ms for e in r_events], dtype=float)
        r_errors = np.array([1.0 if _is_error(e) else 0.0 for e in r_events], dtype=float)

        r_p95 = float(np.percentile(r_latencies, 95))
        r_err_rate = float(np.mean(r_errors))

        b_latencies = np.array([e.latency_ms for e in b_events], dtype=float) if b_events else None
        b_errors = (
            np.array([1.0 if _is_error(e) else 0.0 for e in b_events], dtype=float)
            if b_events
            else None
        )

        base_p95 = float(np.percentile(b_latencies, 95)) if b_latencies is not None and len(b_latencies) >= 10 else 180.0
        base_err = float(np.mean(b_errors)) if b_errors is not None and len(b_errors) >= 10 else 0.01

        # 1. Error-rate threshold & z-score spike detection
        err_triggered = False
        if r_err_rate >= error_rate_threshold:
            severity = "critical" if r_err_rate >= 0.30 else "high"
            ratio = round((r_err_rate - base_err) / max(base_err, 0.01), 2)
            findings.append(
                DetectedAnomaly(
                    service=service,
                    detector="threshold",
                    metric_name="error_rate",
                    observed_value=round(r_err_rate * 100.0, 2),
                    baseline_value=round(base_err * 100.0, 2),
                    score=round(min(10.0, r_err_rate * 10.0 + ratio * 0.1), 2),
                    severity=severity,
                    summary=(
                        f"Error rate spiked to {r_err_rate * 100:.1f}% on {service} "
                        f"(baseline {base_err * 100:.1f}%, threshold {error_rate_threshold * 100:.0f}%)."
                    ),
                )
            )
            err_triggered = True

        # 2. Latency p95 rolling z-score / threshold detection
        lat_triggered = False
        if b_latencies is not None and len(b_latencies) >= 15:
            b_mean = float(np.mean(b_latencies))
            b_std = float(np.std(b_latencies))
            r_mean = float(np.mean(r_latencies))
            zscore = (r_mean - b_mean) / max(b_std, 12.0)
            if zscore >= zscore_threshold and r_p95 >= max(350.0, base_p95 * 1.8):
                severity = "critical" if r_p95 >= p95_latency_threshold_ms * 1.6 else "high"
                findings.append(
                    DetectedAnomaly(
                        service=service,
                        detector="zscore",
                        metric_name="latency_p95_ms",
                        observed_value=round(r_p95, 1),
                        baseline_value=round(base_p95, 1),
                        score=round(zscore, 2),
                        severity=severity,
                        summary=(
                            f"Latency p95 surged to {r_p95:.0f} ms on {service} "
                            f"(baseline {base_p95:.0f} ms, z-score={zscore:.2f})."
                        ),
                    )
                )
                lat_triggered = True

        if not lat_triggered and r_p95 >= p95_latency_threshold_ms:
            severity = "critical" if r_p95 >= p95_latency_threshold_ms * 1.8 else "high"
            findings.append(
                DetectedAnomaly(
                    service=service,
                    detector="threshold",
                    metric_name="latency_p95_ms",
                    observed_value=round(r_p95, 1),
                    baseline_value=round(base_p95, 1),
                    score=round(r_p95 / p95_latency_threshold_ms, 2),
                    severity=severity,
                    summary=(
                        f"Latency p95 exceeded SLA at {r_p95:.0f} ms on {service} "
                        f"(threshold {p95_latency_threshold_ms:.0f} ms)."
                    ),
                )
            )
            lat_triggered = True

        # 3. Multivariate Isolation Forest across latency + error flag (catches subtle drifts)
        if (
            use_isolation_forest
            and not (err_triggered or lat_triggered)
            and b_latencies is not None
            and len(b_latencies) >= 30
        ):
            try:
                base_X = np.column_stack(
                    [
                        b_latencies,
                        b_errors,
                        np.array([1.0 if s.status_code >= 400 else 0.0 for s in b_events]),
                    ]
                )
                recent_X = np.column_stack(
                    [
                        r_latencies,
                        r_errors,
                        np.array([1.0 if s.status_code >= 400 else 0.0 for s in r_events]),
                    ]
                )
                model = IsolationForest(
                    n_estimators=60,
                    contamination=0.05,
                    random_state=42,
                )
                model.fit(base_X)
                preds = model.predict(recent_X)
                outlier_ratio = float(np.mean(preds == -1))
                if outlier_ratio >= 0.35:
                    findings.append(
                        DetectedAnomaly(
                            service=service,
                            detector="isolation_forest",
                            metric_name="multivariate_drift",
                            observed_value=round(outlier_ratio * 100.0, 1),
                            baseline_value=5.0,
                            score=round(outlier_ratio * 10.0, 2),
                            severity="medium",
                            summary=(
                                f"Isolation Forest flagged {outlier_ratio * 100:.0f}% anomalous "
                                f"events on {service} (p95={r_p95:.0f} ms, err={r_err_rate * 100:.1f}%)."
                            ),
                        )
                    )
            except Exception as exc:
                logger.debug("Isolation Forest skipped for %s: %s", service, exc)

    return findings


def split_windows(
    now: datetime | None = None, window_seconds: int = 60
) -> tuple[datetime, datetime, datetime]:
    """Return (baseline_start, recent_start, now)."""
    end = now or datetime.now(timezone.utc)
    recent_start = end - timedelta(seconds=window_seconds)
    baseline_start = recent_start - timedelta(seconds=window_seconds * 4)
    return baseline_start, recent_start, end
