"""Configurable telemetry data retention and automated background pruning."""

from datetime import datetime, timedelta, timezone
import logging

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AlertRecord, AnomalyEvent, Incident, LogEvent, RetentionPolicy

logger = logging.getLogger("pulseops.retention")


def get_or_create_policy(db: Session, settings: Settings) -> RetentionPolicy:
    policy = db.get(RetentionPolicy, 1)
    if policy is None:
        policy = RetentionPolicy(
            id=1,
            retention_days=settings.retention_days,
            max_events=settings.retention_max_events,
            cleanup_interval_minutes=settings.retention_cleanup_interval_minutes,
            prune_resolved_incidents_days=settings.prune_resolved_incidents_days,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(policy)
        db.flush()
    return policy


def prune_expired_data(db: Session, settings: Settings) -> dict:
    """Apply configured age-based and row-cap retention policies across telemetry tables."""
    now = datetime.now(timezone.utc)
    policy = get_or_create_policy(db, settings)

    log_cutoff = now - timedelta(days=policy.retention_days)
    inc_cutoff = now - timedelta(days=policy.prune_resolved_incidents_days)

    del_logs = db.execute(delete(LogEvent).where(LogEvent.timestamp < log_cutoff)).rowcount or 0
    del_anom = db.execute(delete(AnomalyEvent).where(AnomalyEvent.detected_at < log_cutoff)).rowcount or 0
    del_alerts = db.execute(delete(AlertRecord).where(AlertRecord.created_at < log_cutoff)).rowcount or 0
    del_inc = (
        db.execute(
            delete(Incident).where(
                Incident.status == "resolved",
                Incident.resolved_at.is_not(None),
                Incident.resolved_at < inc_cutoff,
            )
        ).rowcount
        or 0
    )

    # Enforce hard max_events cap (drop oldest rows beyond policy.max_events)
    total_logs = int(db.scalar(select(func.count(LogEvent.id))) or 0)
    if total_logs > policy.max_events:
        excess = total_logs - policy.max_events
        oldest_ids = list(
            db.scalars(
                select(LogEvent.id).order_by(LogEvent.timestamp.asc(), LogEvent.id.asc()).limit(excess)
            ).all()
        )
        if oldest_ids:
            cap_deleted = db.execute(delete(LogEvent).where(LogEvent.id.in_(oldest_ids))).rowcount or 0
            del_logs += cap_deleted

    remaining = int(db.scalar(select(func.count(LogEvent.id))) or 0)
    total_deleted = int(del_logs + del_anom + del_alerts + del_inc)
    policy.last_pruned_at = now
    policy.last_pruned_deleted = total_deleted
    db.flush()

    if total_deleted > 0:
        logger.info(
            "Retention prune deleted %d records (logs=%d, anomalies=%d, alerts=%d, incidents=%d).",
            total_deleted,
            del_logs,
            del_anom,
            del_alerts,
            del_inc,
        )

    return {
        "deleted_logs": int(del_logs),
        "deleted_anomalies": int(del_anom),
        "deleted_alerts": int(del_alerts),
        "deleted_incidents": int(del_inc),
        "total_deleted": total_deleted,
        "remaining_logs": remaining,
        "pruned_at": now,
    }
