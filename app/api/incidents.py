"""Clustered incident management and grounded root-cause analysis endpoints."""

import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Incident, LogEvent, RegisteredService
from app.rca import EvidenceLog, generate_grounded_rca
from app.schemas import IncidentOut, RCAReportOut
from app.security import Principal, record_audit_event, require_access

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])


def _serialize_incident(inc: Incident) -> IncidentOut:
    try:
        endpoints = json.loads(inc.affected_endpoints or "[]")
    except json.JSONDecodeError:
        endpoints = []
    try:
        citations = json.loads(inc.rca_citations_json or "[]")
    except json.JSONDecodeError:
        citations = []
    return IncidentOut(
        id=inc.id,
        fingerprint=inc.fingerprint,
        title=inc.title,
        service=inc.service,
        endpoint=inc.endpoint,
        kind=inc.kind,
        severity=inc.severity,
        status=inc.status,
        normalized_signature=inc.normalized_signature,
        sample_message=inc.sample_message,
        sample_stack_trace=inc.sample_stack_trace,
        occurrence_count=inc.occurrence_count,
        affected_endpoints=endpoints,
        rca_summary=inc.rca_summary,
        rca_source=inc.rca_source,
        rca_confidence=inc.rca_confidence,
        citations=citations,
        first_seen=inc.first_seen,
        last_seen=inc.last_seen,
        resolved_at=inc.resolved_at,
    )


def _tenant_services(db: Session, principal: Principal) -> set[str] | None:
    if not principal.is_tenant_restricted:
        return None
    return set(
        db.scalars(
            select(RegisteredService.name).where(RegisteredService.app_name.in_(principal.allowed_apps))
        ).all()
    )


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    service: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("viewer")),
) -> list[IncidentOut]:
    allowed_svcs = _tenant_services(db, principal)
    if allowed_svcs is not None:
        if service and service not in allowed_svcs:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to service.")
        if not allowed_svcs:
            return []
    stmt = select(Incident).order_by(Incident.last_seen.desc(), Incident.occurrence_count.desc())
    if allowed_svcs is not None:
        stmt = stmt.where(Incident.service.in_(allowed_svcs))
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter)
    if service:
        stmt = stmt.where(Incident.service == service)
    rows = db.scalars(stmt.limit(limit)).all()
    return [_serialize_incident(inc) for inc in rows]


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(
    incident_id: int,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("viewer")),
) -> IncidentOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    allowed_svcs = _tenant_services(db, principal)
    if allowed_svcs is not None and inc.service not in allowed_svcs:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to incident.")
    return _serialize_incident(inc)


@router.post("/{incident_id}/ack", response_model=IncidentOut)
def acknowledge_incident(
    incident_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> IncidentOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    inc.status = "acknowledged"
    record_audit_event(
        db,
        actor=principal.username,
        action="incident.ack",
        resource=f"incident:{inc.id}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc)


@router.post("/{incident_id}/resolve", response_model=IncidentOut)
def resolve_incident(
    incident_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> IncidentOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    inc.status = "resolved"
    inc.resolved_at = datetime.now(UTC)
    record_audit_event(
        db,
        actor=principal.username,
        action="incident.resolve",
        resource=f"incident:{inc.id}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(inc)
    return _serialize_incident(inc)


@router.get("/{incident_id}/rca", response_model=RCAReportOut)
async def get_incident_rca(
    incident_id: int,
    request: Request,
    refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("viewer")),
) -> RCAReportOut:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    allowed_svcs = _tenant_services(db, principal)
    if allowed_svcs is not None and inc.service not in allowed_svcs:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to incident.")

    ev_rows = db.scalars(
        select(LogEvent)
        .where(LogEvent.incident_id == inc.id)
        .order_by(LogEvent.timestamp.desc())
        .limit(20)
    ).all()
    if not ev_rows:
        ev_rows = db.scalars(
            select(LogEvent)
            .where(LogEvent.service == inc.service)
            .order_by(LogEvent.latency_ms.desc())
            .limit(12)
        ).all()

    evidence = [
        EvidenceLog(
            id=r.id,
            timestamp=(
                r.timestamp if r.timestamp.tzinfo else r.timestamp.replace(tzinfo=UTC)
            ).isoformat(),
            service=r.service,
            endpoint=r.endpoint,
            status_code=r.status_code,
            latency_ms=r.latency_ms,
            level=r.level,
            message=r.message,
            stack_trace=r.stack_trace,
        )
        for r in ev_rows
    ]
    settings = request.app.state.settings
    report = await generate_grounded_rca(
        incident_id=inc.id,
        service=inc.service,
        title=inc.title,
        events=evidence,
        kind=inc.kind,
        openai_api_key=settings.openai_api_key if refresh else "",
        openai_model=settings.openai_model,
    )
    if refresh:
        inc.rca_summary = report["summary"]
        inc.rca_source = report["source"]
        inc.rca_confidence = report["confidence"]
        inc.rca_citations_json = json.dumps(report["citations"])
        db.commit()
    return RCAReportOut(**report)
