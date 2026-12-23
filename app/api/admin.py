"""Deployment security, auth/RBAC, data retention, secure webhooks, and audit log APIs."""

import hmac
import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, LogEvent, UserAccount, WebhookConfig
from app.retention import get_or_create_policy, prune_expired_data
from app.schemas import (
    AuditLogOut,
    AuthStatusOut,
    LoginIn,
    LoginOut,
    RetentionPolicyIn,
    RetentionPolicyOut,
    RetentionPruneResultOut,
    SecretRotationOut,
    UserCreateIn,
    UserOut,
    WebhookConfigIn,
    WebhookConfigOut,
)
from app.security import (
    Principal,
    create_session_token,
    encrypt_secret,
    get_encryption_key_count,
    get_optional_principal,
    hash_password,
    record_audit_event,
    require_access,
    rotate_encrypted_secret,
    validate_webhook_url,
    verify_password,
)

router = APIRouter(prefix="/api/v1", tags=["security-and-admin"])


def _parse_apps(raw_json: str) -> list[str]:
    try:
        items = json.loads(raw_json or "[]")
        return sorted({str(a).strip() for a in items if str(a).strip()})
    except json.JSONDecodeError:
        return []


def _serialize_user(user: UserAccount) -> UserOut:
    return UserOut(
        id=user.id,
        username=user.username,
        role=user.role,
        allowed_apps=_parse_apps(user.allowed_apps_json),
        is_active=user.is_active,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


# --- Authentication & Session Management ---
@router.get("/auth/status", response_model=AuthStatusOut)
def auth_status(request: Request, db: Session = Depends(get_db)) -> AuthStatusOut:
    settings = request.app.state.settings
    principal = get_optional_principal(request, db)
    return AuthStatusOut(
        auth_enabled=settings.auth_enabled,
        authenticated=(principal is not None) or (not settings.auth_enabled),
        username=principal.username if principal else ("demo-admin" if not settings.auth_enabled else ""),
        role=principal.role if principal else ("admin" if not settings.auth_enabled else "anonymous"),
        allowed_apps=sorted(principal.allowed_apps) if principal else [],
        require_ingest_api_key=settings.require_ingest_api_key or bool(settings.ingest_api_key),
        webhook_require_https=settings.webhook_require_https,
        cors_origins=settings.parsed_cors_origins,
    )


@router.post("/auth/login", response_model=LoginOut)
def login(
    payload: LoginIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> LoginOut:
    settings = request.app.state.settings
    role: str | None = None
    allowed_apps: list[str] = []
    user = db.scalar(select(UserAccount).where(UserAccount.username == payload.username))

    if user is not None and user.is_active and verify_password(payload.password, user.password_hash):
        role = user.role
        allowed_apps = _parse_apps(user.allowed_apps_json)
        user.last_login_at = datetime.now(UTC)
    elif (
        settings.admin_password
        and hmac.compare_digest(payload.username, settings.admin_username)
        and hmac.compare_digest(payload.password, settings.admin_password)
    ):
        role = "admin"

    if role is None:
        record_audit_event(
            db,
            actor=payload.username,
            action="auth.login_failed",
            resource="session",
            ip_address=request.client.host if request.client else "",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token, exp_iso = create_session_token(
        payload.username, role, settings, allowed_apps=allowed_apps
    )
    response.set_cookie(
        key="pulseops_session",
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.is_production,
        max_age=settings.session_ttl_hours * 3600,
    )
    record_audit_event(
        db,
        actor=payload.username,
        action="auth.login",
        resource="session",
        detail=f"role={role}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    return LoginOut(
        access_token=token,
        username=payload.username,
        role=role,
        expires_at=exp_iso,
    )


@router.post("/auth/logout")
def logout(response: Response) -> dict:
    response.delete_cookie("pulseops_session")
    return {"status": "logged_out"}


# --- RBAC User Management ---
@router.get("/admin/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("admin")),
) -> list[UserOut]:
    rows = db.scalars(select(UserAccount).order_by(UserAccount.created_at.desc())).all()
    return [_serialize_user(u) for u in rows]


@router.post("/admin/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> UserOut:
    if db.scalar(select(UserAccount).where(UserAccount.username == payload.username)) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists.")
    apps = sorted({a.strip() for a in payload.allowed_apps if a.strip()})
    user = UserAccount(
        username=payload.username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        allowed_apps_json=json.dumps(apps),
        is_active=True,
    )
    db.add(user)
    record_audit_event(
        db,
        actor=principal.username,
        action="user.create",
        resource=f"user:{payload.username}",
        detail=f"role={payload.role} apps={apps or 'all'}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(user)
    return _serialize_user(user)


@router.post("/admin/security/rotate-secrets", response_model=SecretRotationOut)
def rotate_webhook_secrets(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> SecretRotationOut:
    """Re-encrypt all stored webhook signing secrets with the current primary MultiFernet key."""
    settings = request.app.state.settings
    hooks = list(db.scalars(select(WebhookConfig)).all())
    rotated = 0
    skipped = 0
    for wh in hooks:
        if not wh.signing_secret:
            skipped += 1
            continue
        wh.signing_secret = rotate_encrypted_secret(wh.signing_secret, settings)
        wh.updated_at = datetime.now(UTC)
        rotated += 1
    record_audit_event(
        db,
        actor=principal.username,
        action="security.rotate_secrets",
        resource="webhook_configs",
        detail=f"rotated={rotated} skipped={skipped}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    return SecretRotationOut(
        rotated_count=rotated,
        skipped_count=skipped,
        active_key_slots=get_encryption_key_count(settings),
    )


# --- Data Retention Management ---
@router.get("/admin/retention", response_model=RetentionPolicyOut)
def get_retention_policy(
    request: Request,
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> RetentionPolicyOut:
    policy = get_or_create_policy(db, request.app.state.settings)
    db.commit()
    stored_events = int(db.scalar(select(func.count(LogEvent.id))) or 0)
    oldest = db.scalar(select(func.min(LogEvent.timestamp)))
    return RetentionPolicyOut(
        retention_days=policy.retention_days,
        max_events=policy.max_events,
        cleanup_interval_minutes=policy.cleanup_interval_minutes,
        prune_resolved_incidents_days=policy.prune_resolved_incidents_days,
        last_pruned_at=policy.last_pruned_at,
        last_pruned_deleted=policy.last_pruned_deleted,
        stored_events=stored_events,
        oldest_event_at=oldest,
        updated_at=policy.updated_at,
    )


@router.put("/admin/retention", response_model=RetentionPolicyOut)
def update_retention_policy(
    payload: RetentionPolicyIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> RetentionPolicyOut:
    policy = get_or_create_policy(db, request.app.state.settings)
    policy.retention_days = payload.retention_days
    policy.max_events = payload.max_events
    policy.cleanup_interval_minutes = payload.cleanup_interval_minutes
    policy.prune_resolved_incidents_days = payload.prune_resolved_incidents_days
    policy.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        actor=principal.username,
        action="retention.update",
        resource="retention_policy",
        detail=(
            f"days={payload.retention_days} max_events={payload.max_events} "
            f"interval_m={payload.cleanup_interval_minutes}"
        ),
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    return get_retention_policy(request, db, principal)


@router.post("/admin/retention/prune", response_model=RetentionPruneResultOut)
def trigger_retention_prune(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> RetentionPruneResultOut:
    result = prune_expired_data(db, request.app.state.settings)
    record_audit_event(
        db,
        actor=principal.username,
        action="retention.prune",
        resource="telemetry",
        detail=f"deleted={result['total_deleted']} remaining_logs={result['remaining_logs']}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    return RetentionPruneResultOut(**result)


# --- Secure Webhook Configuration (SSRF-validated + HMAC secret) ---
def _serialize_webhook(wh: WebhookConfig) -> WebhookConfigOut:
    return WebhookConfigOut(
        id=wh.id,
        name=wh.name,
        url=wh.url,
        channel=wh.channel,
        has_secret=bool(wh.signing_secret),
        min_severity=wh.min_severity,
        is_active=wh.is_active,
        updated_at=wh.updated_at,
    )


@router.get("/admin/webhooks", response_model=list[WebhookConfigOut])
def list_webhooks(
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("admin")),
) -> list[WebhookConfigOut]:
    rows = db.scalars(select(WebhookConfig).order_by(WebhookConfig.updated_at.desc())).all()
    return [_serialize_webhook(w) for w in rows]


@router.post("/admin/webhooks", response_model=WebhookConfigOut, status_code=status.HTTP_201_CREATED)
def upsert_webhook(
    payload: WebhookConfigIn,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> WebhookConfigOut:
    settings = request.app.state.settings
    try:
        safe_url = validate_webhook_url(
            payload.url,
            require_https=settings.webhook_require_https or settings.is_production,
            allow_private_ips=settings.webhook_allow_private_ips,
            allowed_hosts=settings.parsed_webhook_hosts,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    existing = db.scalar(select(WebhookConfig).where(WebhookConfig.name == payload.name))
    encrypted_secret = encrypt_secret(payload.signing_secret, settings) if payload.signing_secret else ""
    if existing is None:
        wh = WebhookConfig(
            name=payload.name,
            url=safe_url,
            channel=payload.channel,
            signing_secret=encrypted_secret,
            min_severity=payload.min_severity,
            is_active=payload.is_active,
            updated_at=datetime.now(UTC),
        )
        db.add(wh)
        db.flush()
    else:
        existing.url = safe_url
        existing.channel = payload.channel
        if encrypted_secret:
            existing.signing_secret = encrypted_secret
        existing.min_severity = payload.min_severity
        existing.is_active = payload.is_active
        existing.updated_at = datetime.now(UTC)
        wh = existing

    record_audit_event(
        db,
        actor=principal.username,
        action="webhook.upsert",
        resource=f"webhook:{wh.name}",
        detail=f"channel={wh.channel} active={wh.is_active} signed={bool(wh.signing_secret)}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    db.refresh(wh)
    return _serialize_webhook(wh)


@router.delete("/admin/webhooks/{webhook_id}")
def delete_webhook(
    webhook_id: int,
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_access("admin")),
) -> dict:
    wh = db.get(WebhookConfig, webhook_id)
    if wh is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found.")
    name = wh.name
    db.delete(wh)
    record_audit_event(
        db,
        actor=principal.username,
        action="webhook.delete",
        resource=f"webhook:{name}",
        ip_address=request.client.host if request.client else "",
    )
    db.commit()
    return {"status": "deleted", "name": name}


# --- Security Audit Log ---
@router.get("/admin/audit", response_model=list[AuditLogOut])
def get_audit_logs(
    limit: int = Query(default=40, ge=1, le=200),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("admin")),
) -> list[AuditLog]:
    return list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all())
