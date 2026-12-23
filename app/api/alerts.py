"""Alerts feed and secure webhook smoke-test endpoint."""

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerts import dispatch_alert
from app.database import get_db
from app.models import AlertRecord
from app.schemas import AlertOut
from app.security import Principal, require_access

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.get("", response_model=list[AlertOut])
def list_alerts(
    limit: int = Query(default=30, ge=1, le=100),
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("viewer")),
) -> list[AlertRecord]:
    return list(
        db.scalars(select(AlertRecord).order_by(AlertRecord.created_at.desc()).limit(limit)).all()
    )


@router.post("/test", response_model=AlertOut)
async def send_test_alert(
    request: Request,
    db: Session = Depends(get_db),
    _principal: Principal = Depends(require_access("admin")),
) -> AlertRecord:
    settings = request.app.state.settings
    record = await dispatch_alert(
        db,
        title="PulseOps Alert Channel Test",
        message="Smoke test alert triggered from the dashboard. Webhook integration is operational.",
        severity="medium",
        webhook_url=settings.alert_webhook_url,
        webhook_secret=settings.alert_webhook_secret,
        settings=settings,
    )
    db.commit()
    db.refresh(record)
    return record
