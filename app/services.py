"""Automatic service discovery, registration, and per-service health aggregation."""

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Incident, RegisteredService


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def upsert_service_stats(
    db: Session,
    *,
    name: str,
    app_name: str = "",
    environment: str = "default",
    version: str = "",
    sdk_version: str = "",
    api_key_id: int | None = None,
    events_added: int = 0,
    errors_added: int = 0,
    latency_sum: float = 0.0,
    seen_at: datetime | None = None,
    metadata: dict[str, Any] | None = None,
    auto_registered: bool = True,
) -> RegisteredService:
    ts = seen_at or datetime.now(UTC)
    svc = db.scalar(select(RegisteredService).where(RegisteredService.name == name))
    if svc is None:
        svc = RegisteredService(
            name=name[:80],
            app_name=(app_name or name)[:80],
            environment=(environment or "default")[:32],
            version=(version or "unknown")[:40],
            sdk_version=(sdk_version or "")[:40],
            auto_registered=auto_registered,
            api_key_id=api_key_id,
            event_count=events_added,
            error_count=errors_added,
            total_latency_ms=latency_sum,
            metadata_json=json.dumps(metadata or {}, default=str),
            first_seen=ts,
            last_seen=ts,
        )
        db.add(svc)
        db.flush()
    else:
        if app_name:
            svc.app_name = app_name[:80]
        if environment and environment != "default":
            svc.environment = environment[:32]
        if version:
            svc.version = version[:40]
        if sdk_version:
            svc.sdk_version = sdk_version[:40]
        if api_key_id is not None and svc.api_key_id is None:
            svc.api_key_id = api_key_id
        if not auto_registered:
            svc.auto_registered = False
        if metadata:
            try:
                cur = json.loads(svc.metadata_json or "{}")
            except json.JSONDecodeError:
                cur = {}
            cur.update(metadata)
            svc.metadata_json = json.dumps(cur, default=str)
        svc.event_count += events_added
        svc.error_count += errors_added
        svc.total_latency_ms += latency_sum
        if _ensure_utc(ts) > _ensure_utc(svc.last_seen):
            svc.last_seen = ts
    return svc


def list_services_with_stats(
    db: Session,
    *,
    stale_after_seconds: int = 300,
    allowed_apps: set[str] | None = None,
) -> list[dict]:
    now = datetime.now(UTC)
    stmt = select(RegisteredService).order_by(RegisteredService.last_seen.desc())
    if allowed_apps:
        stmt = stmt.where(RegisteredService.app_name.in_(allowed_apps))
    services = list(db.scalars(stmt).all())
    open_inc_counts = dict(
        db.execute(
            select(Incident.service, func.count(Incident.id))
            .where(Incident.status == "open")
            .group_by(Incident.service)
        ).all()
    )

    out: list[dict] = []
    for svc in services:
        age_s = (now - _ensure_utc(svc.last_seen)).total_seconds()
        open_inc = int(open_inc_counts.get(svc.name, 0))
        if open_inc > 0:
            status = "degraded"
        elif age_s > stale_after_seconds:
            status = "stale"
        else:
            status = "online"

        err_rate = round((svc.error_count / svc.event_count) * 100.0, 2) if svc.event_count else 0.0
        avg_lat = round(svc.total_latency_ms / svc.event_count, 1) if svc.event_count else 0.0
        try:
            meta = json.loads(svc.metadata_json or "{}")
        except json.JSONDecodeError:
            meta = {}
        out.append(
            {
                "id": svc.id,
                "name": svc.name,
                "app_name": svc.app_name,
                "environment": svc.environment,
                "version": svc.version,
                "sdk_version": svc.sdk_version,
                "auto_registered": svc.auto_registered,
                "status": status,
                "event_count": svc.event_count,
                "error_count": svc.error_count,
                "error_rate": err_rate,
                "avg_latency_ms": avg_lat,
                "open_incidents": open_inc,
                "metadata": meta,
                "first_seen": svc.first_seen,
                "last_seen": svc.last_seen,
            }
        )
    return out
