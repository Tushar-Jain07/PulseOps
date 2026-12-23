"""Service registry endpoints: auto-discovered & explicitly registered services."""

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import RegisteredService
from app.schemas import ServiceOut, ServiceRegisterIn
from app.security import (
    Principal,
    lookup_api_key,
    parse_scopes,
    record_audit_event,
    require_access,
)
from app.services import list_services_with_stats, upsert_service_stats

router = APIRouter(prefix="/api/v1/services", tags=["services"])


@router.get("", response_model=list[ServiceOut])
def get_services(
    stale_after_seconds: int = Query(default=300, ge=30, le=86400),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("viewer")),
) -> list[dict]:
    allowed = principal.allowed_apps if principal.is_tenant_restricted else None
    return list_services_with_stats(db, stale_after_seconds=stale_after_seconds, allowed_apps=allowed)


@router.post("/register", response_model=ServiceOut, status_code=status.HTTP_201_CREATED)
def register_service(
    payload: ServiceRegisterIn,
    request: Request,
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict:
    """Explicitly register a service (used by the SDK on startup or admin automation)."""
    settings = request.app.state.settings
    api_key_id: int | None = None
    app_name = payload.app_name
    actor = "sdk"

    if x_api_key:
        ak = lookup_api_key(db, x_api_key.strip())
        if ak is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid, expired, or revoked X-API-Key.",
            )
        scopes = parse_scopes(ak.scopes)
        if "ingest" not in scopes and "admin" not in scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="API key lacks 'ingest' scope for service registration.",
            )
        api_key_id = ak.id
        app_name = app_name or ak.app_name
        actor = f"key:{ak.name}"
    elif settings.require_ingest_api_key or settings.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="X-API-Key required to register services.",
        )

    upsert_service_stats(
        db,
        name=payload.name,
        app_name=app_name,
        environment=payload.environment,
        version=payload.version,
        sdk_version=payload.sdk_version,
        api_key_id=api_key_id,
        metadata=payload.metadata,
        auto_registered=False,
    )
    record_audit_event(
        db,
        actor=actor,
        action="service.register",
        resource=f"service:{payload.name}",
        detail=f"env={payload.environment} version={payload.version} sdk={payload.sdk_version}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    rows = list_services_with_stats(db)
    match = next((r for r in rows if r["name"] == payload.name), None)
    assert match is not None
    return match


@router.delete("/{service_name}", status_code=status.HTTP_200_OK)
def unregister_service(
    service_name: str,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> dict:
    svc = db.scalar(select(RegisteredService).where(RegisteredService.name == service_name))
    if svc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service not found.")
    db.delete(svc)
    record_audit_event(
        db,
        actor=principal.username,
        action="service.unregister",
        resource=f"service:{service_name}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    return {"status": "deleted", "service": service_name}
