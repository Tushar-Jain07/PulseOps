"""Metrics aggregation with optional per-service filtering."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone

import numpy as np
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AnomalyEvent, Incident, LogEvent, RegisteredService


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _percentiles(values: list[float]) -> tuple[float, float, float]:
    if not values:
        return 0.0, 0.0, 0.0
    arr = np.array(values, dtype=float)
    return (
        round(float(np.percentile(arr, 50)), 1),
        round(float(np.percentile(arr, 95)), 1),
        round(float(np.percentile(arr, 99)), 1),
    )


def compute_overview(
    db: Session,
    *,
    window_minutes: int = 15,
    service: str | None = None,
    queue_backend: str = "memory",
    queue_depth: int = 0,
    processed_total: int = 0,
    simulator_running: bool = False,
    active_outages: list[dict] | None = None,
) -> dict:
    now = datetime.now(timezone.utc)
    since = now - timedelta(minutes=window_minutes)

    stmt = select(LogEvent.latency_ms, LogEvent.status_code, LogEvent.level, LogEvent.timestamp).where(
        LogEvent.timestamp >= since
    )
    if service:
        stmt = stmt.where(LogEvent.service == service)
    events = db.execute(stmt).all()

    total_events = len(events)
    latencies = [float(r[0]) for r in events]
    total_errors = sum(1 for r in events if int(r[1]) >= 500 or str(r[2]).upper() in {"ERROR", "CRITICAL"})
    p50, p95, p99 = _percentiles(latencies)
    rps = round(total_events / max(1, window_minutes * 60), 2)
    error_rate = round((total_errors / total_events) * 100.0, 2) if total_events else 0.0

    err_stmt = select(func.count(LogEvent.id)).where(
        (LogEvent.status_code >= 500) | (LogEvent.level.in_(["ERROR", "CRITICAL"]))
    )
    inc_total_stmt = select(func.count(Incident.id))
    inc_open_stmt = select(func.count(Incident.id)).where(Incident.status == "open")
    inc_cluster_stmt = select(func.count(Incident.id)).where(Incident.kind == "error_cluster")
    anom_stmt = select(func.count(AnomalyEvent.id)).where(AnomalyEvent.detected_at >= since)
    if service:
        err_stmt = err_stmt.where(LogEvent.service == service)
        inc_total_stmt = inc_total_stmt.where(Incident.service == service)
        inc_open_stmt = inc_open_stmt.where(Incident.service == service)
        inc_cluster_stmt = inc_cluster_stmt.where(Incident.service == service)
        anom_stmt = anom_stmt.where(AnomalyEvent.service == service)

    all_error_events = db.scalar(err_stmt) or 0
    total_incidents = db.scalar(inc_total_stmt) or 0
    open_incidents = db.scalar(inc_open_stmt) or 0
    error_clusters = db.scalar(inc_cluster_stmt) or 0

    noise_reduction_pct = 0.0
    if all_error_events > 0 and error_clusters > 0:
        noise_reduction_pct = round(max(0.0, (1.0 - (error_clusters / all_error_events)) * 100.0), 1)

    anomalies_recent = db.scalar(anom_stmt) or 0
    services_count = db.scalar(select(func.count(RegisteredService.id))) or 0

    return {
        "window_minutes": window_minutes,
        "service_filter": service,
        "total_events": total_events,
        "total_error_events": total_errors,
        "requests_per_sec": rps,
        "error_rate": error_rate,
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "open_incidents": int(open_incidents),
        "total_incidents": int(total_incidents),
        "noise_reduction_pct": noise_reduction_pct,
        "anomalies_recent": int(anomalies_recent),
        "services_count": int(services_count),
        "queue_backend": queue_backend,
        "queue_depth": queue_depth,
        "processed_total": processed_total,
        "simulator_running": simulator_running,
        "active_outages": active_outages or [],
    }


def compute_timeseries(
    db: Session, *, window_minutes: int = 10, buckets: int = 24, service: str | None = None
) -> list[dict]:
    now = datetime.now(timezone.utc)
    since = now - timedelta(minutes=window_minutes)
    bucket_sec = max(5.0, (window_minutes * 60.0) / buckets)

    stmt = (
        select(LogEvent.timestamp, LogEvent.latency_ms, LogEvent.status_code, LogEvent.level)
        .where(LogEvent.timestamp >= since)
        .order_by(LogEvent.timestamp.asc())
    )
    if service:
        stmt = stmt.where(LogEvent.service == service)
    rows = db.execute(stmt).all()

    grouped: dict[int, list[tuple[float, bool]]] = defaultdict(list)
    for ts, lat, code, lvl in rows:
        ts_utc = _ensure_utc(ts)
        idx = int((ts_utc - since).total_seconds() // bucket_sec)
        idx = max(0, min(buckets - 1, idx))
        is_err = int(code) >= 500 or str(lvl).upper() in {"ERROR", "CRITICAL"}
        grouped[idx].append((float(lat), is_err))

    series: list[dict] = []
    for i in range(buckets):
        bucket_time = since + timedelta(seconds=i * bucket_sec)
        items = grouped.get(i, [])
        lats = [x[0] for x in items]
        errs = sum(1 for x in items if x[1])
        p50, p95, p99 = _percentiles(lats)
        req_count = len(items)
        series.append(
            {
                "bucket": bucket_time.strftime("%H:%M:%S"),
                "requests": req_count,
                "errors": errs,
                "error_rate": round((errs / req_count) * 100.0, 2) if req_count else 0.0,
                "p50_ms": p50,
                "p95_ms": p95,
                "p99_ms": p99,
            }
        )
    return series


def compute_endpoint_stats(
    db: Session, *, window_minutes: int = 15, limit: int = 12, service: str | None = None
) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    stmt = select(
        LogEvent.service,
        LogEvent.endpoint,
        LogEvent.method,
        LogEvent.latency_ms,
        LogEvent.status_code,
        LogEvent.level,
    ).where(LogEvent.timestamp >= since)
    if service:
        stmt = stmt.where(LogEvent.service == service)
    rows = db.execute(stmt).all()

    grouped: dict[tuple[str, str, str], list[tuple[float, bool]]] = defaultdict(list)
    for svc, ep, meth, lat, code, lvl in rows:
        is_err = int(code) >= 500 or str(lvl).upper() in {"ERROR", "CRITICAL"}
        grouped[(svc, ep, meth)].append((float(lat), is_err))

    stats: list[dict] = []
    for (svc, ep, meth), items in grouped.items():
        lats = [x[0] for x in items]
        errs = sum(1 for x in items if x[1])
        p50, p95, p99 = _percentiles(lats)
        req = len(items)
        stats.append(
            {
                "service": svc,
                "endpoint": ep,
                "method": meth,
                "requests": req,
                "errors": errs,
                "error_rate": round((errs / req) * 100.0, 2) if req else 0.0,
                "p50_ms": p50,
                "p95_ms": p95,
                "p99_ms": p99,
            }
        )
    stats.sort(key=lambda s: (s["error_rate"], s["p95_ms"], s["requests"]), reverse=True)
    return stats[:limit]
