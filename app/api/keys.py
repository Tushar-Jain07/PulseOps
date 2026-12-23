"""Per-application API key management endpoints (hashed storage, scopes, rotate, revoke)."""

from datetime import datetime, timedelta, timezone
import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey
from app.schemas import ApiKeyCreatedOut, ApiKeyCreateIn, ApiKeyOut
from app.security import (
    Principal,
    generate_api_key,
    parse_allowed_services,
    parse_scopes,
    record_audit_event,
    require_access,
)

router = APIRouter(prefix="/api/v1/keys", tags=["api-keys"])


def _serialize_key(ak: ApiKey) -> ApiKeyOut:
    return ApiKeyOut(
        id=ak.id,
        name=ak.name,
        app_name=ak.app_name,
        key_prefix=ak.key_prefix,
        scopes=sorted(parse_scopes(ak.scopes)),
        allowed_services=sorted(parse_allowed_services(ak.allowed_services_json)),
        is_active=ak.is_active,
        requests_count=ak.requests_count,
        created_at=ak.created_at,
        expires_at=ak.expires_at,
        last_used_at=ak.last_used_at,
        revoked_at=ak.revoked_at,
    )


@router.get("", response_model=list[ApiKeyOut])
def list_api_keys(
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("admin")),
) -> list[ApiKeyOut]:
    rows = db.scalars(select(ApiKey).order_by(ApiKey.created_at.desc())).all()
    return [_serialize_key(ak) for ak in rows]


@router.post("", response_model=ApiKeyCreatedOut, status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> ApiKeyCreatedOut:
    raw_key, prefix, key_hash = generate_api_key()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )
    ak = ApiKey(
        name=payload.name,
        app_name=payload.app_name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=",".join(sorted(set(payload.scopes))),
        allowed_services_json=json.dumps(sorted(set(payload.allowed_services))),
        is_active=True,
        expires_at=expires_at,
    )
    db.add(ak)
    db.flush()
    record_audit_event(
        db,
        actor=principal.username,
        action="api_key.create",
        resource=f"api_key:{ak.id}",
        detail=f"Created key '{ak.name}' for app '{ak.app_name}' scopes={ak.scopes}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(ak)
    return ApiKeyCreatedOut(**_serialize_key(ak).model_dump(), api_key=raw_key)


@router.post("/{key_id}/rotate", response_model=ApiKeyCreatedOut)
def rotate_api_key(
    key_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> ApiKeyCreatedOut:
    old = db.get(ApiKey, key_id)
    if old is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
    old.is_active = False
    old.revoked_at = datetime.now(timezone.utc)

    raw_key, prefix, key_hash = generate_api_key()
    new_key = ApiKey(
        name=old.name,
        app_name=old.app_name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=old.scopes,
        allowed_services_json=old.allowed_services_json,
        is_active=True,
        expires_at=old.expires_at,
    )
    db.add(new_key)
    db.flush()
    record_audit_event(
        db,
        actor=principal.username,
        action="api_key.rotate",
        resource=f"api_key:{old.id}->{new_key.id}",
        detail=f"Rotated key '{old.name}' for app '{old.app_name}'",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(new_key)
    return ApiKeyCreatedOut(**_serialize_key(new_key).model_dump(), api_key=raw_key)


@router.delete("/{key_id}", response_model=ApiKeyOut)
def revoke_api_key(
    key_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> ApiKeyOut:
    ak = db.get(ApiKey, key_id)
    if ak is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
    ak.is_active = False
    ak.revoked_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        actor=principal.username,
        action="api_key.revoke",
        resource=f"api_key:{ak.id}",
        detail=f"Revoked key '{ak.name}'",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(ak)
    return _serialize_key(ak)
