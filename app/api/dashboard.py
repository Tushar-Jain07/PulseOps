"""Dashboard telemetry endpoints with multi-service filtering & RBAC protection."""

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.metrics import compute_endpoint_stats, compute_overview, compute_timeseries
from app.models import AnomalyEvent, LogEvent
from app.schemas import AnomalyOut, EndpointStatOut, LogEventOut, OverviewOut, TimeseriesPointOut
from app.security import Principal, require_access

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/overview", response_model=OverviewOut)
async def get_overview(
    request: Request,
    window_minutes: int = Query(default=15, ge=1, le=240),
    service: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> dict:
    queue = request.app.state.queue
    worker = request.app.state.worker
    simulator = request.app.state.simulator
    depth = await queue.depth()
    return compute_overview(
        db,
        window_minutes=window_minutes,
        service=service or None,
        queue_backend=queue.backend_name,
        queue_depth=depth,
        processed_total=worker.processed_total,
        simulator_running=simulator.is_running,
        active_outages=simulator.active_outages(),
    )


@router.get("/timeseries", response_model=list[TimeseriesPointOut])
def get_timeseries(
    window_minutes: int = Query(default=10, ge=1, le=120),
    buckets: int = Query(default=24, ge=6, le=60),
    service: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> list[dict]:
    return compute_timeseries(
        db, window_minutes=window_minutes, buckets=buckets, service=service or None
    )


@router.get("/endpoints", response_model=list[EndpointStatOut])
def get_endpoints(
    window_minutes: int = Query(default=15, ge=1, le=240),
    limit: int = Query(default=12, ge=1, le=50),
    service: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> list[dict]:
    return compute_endpoint_stats(
        db, window_minutes=window_minutes, limit=limit, service=service or None
    )


@router.get("/logs", response_model=list[LogEventOut])
def get_logs(
    limit: int = Query(default=40, ge=1, le=200),
    service: str | None = Query(default=None),
    level: str | None = Query(default=None),
    incident_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> list[LogEvent]:
    stmt = select(LogEvent).order_by(LogEvent.timestamp.desc(), LogEvent.id.desc())
    if service:
        stmt = stmt.where(LogEvent.service == service)
    if level:
        stmt = stmt.where(LogEvent.level == level.upper())
    if incident_id is not None:
        stmt = stmt.where(LogEvent.incident_id == incident_id)
    return list(db.scalars(stmt.limit(limit)).all())


@router.get("/anomalies", response_model=list[AnomalyOut])
def get_anomalies(
    limit: int = Query(default=25, ge=1, le=100),
    service: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> list[AnomalyEvent]:
    stmt = select(AnomalyEvent).order_by(AnomalyEvent.detected_at.desc())
    if service:
        stmt = stmt.where(AnomalyEvent.service == service)
    return list(db.scalars(stmt.limit(limit)).all())
