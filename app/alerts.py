"""Alert dispatcher with DB webhook configs, SSRF guard, and HMAC-SHA256 signing."""

from datetime import datetime, timezone
import json
import logging
import time

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AlertRecord, Incident, WebhookConfig
from app.security import decrypt_secret, sign_webhook_payload, validate_webhook_url

logger = logging.getLogger("pulseops.alerts")

_SEV_RANK = {"medium": 1, "high": 2, "critical": 3}


def should_send_alert(incident: Incident, cooldown_seconds: int, now: datetime | None = None) -> bool:
    if incident.last_alerted_at is None:
        return True
    ref = now or datetime.now(timezone.utc)
    last = incident.last_alerted_at
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    return (ref - last).total_seconds() >= cooldown_seconds


def _build_payload(channel: str, severity: str, title: str, message: str) -> dict:
    if channel == "discord":
        return {"content": f"**[{severity.upper()}] {title}**\n{message}"}
    if channel == "slack":
        return {"text": f"*[{severity.upper()}] {title}*\n{message}"}
    return {
        "event": "pulseops.alert",
        "severity": severity,
        "title": title,
        "message": message,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


async def _send_signed_webhook(
    *,
    url: str,
    channel: str,
    secret: str,
    severity: str,
    title: str,
    message: str,
    settings: Settings | None = None,
) -> str:
    try:
        validate_webhook_url(
            url,
            require_https=settings.webhook_require_https if settings else False,
            allow_private_ips=settings.webhook_allow_private_ips if settings else False,
            allowed_hosts=settings.parsed_webhook_hosts if settings else set(),
        )
    except ValueError as exc:
        logger.warning("Blocked webhook URL (%s): %s", url, exc)
        return "blocked:ssrf"

    body_dict = _build_payload(channel, severity, title, message)
    raw_body = json.dumps(body_dict).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "PulseOps-Webhook/1.0"}
    if secret:
        ts = str(int(time.time()))
        headers["X-PulseOps-Signature"] = sign_webhook_payload(secret, raw_body, ts)

    import asyncio

    last_err = "unknown"
    async with httpx.AsyncClient(timeout=6.0) as client:
        for attempt in range(3):
            try:
                resp = await client.post(url, content=raw_body, headers=headers)
                if resp.status_code < 500:
                    resp.raise_for_status()
                    return "delivered"
                last_err = f"HTTP{resp.status_code}"
            except Exception as exc:
                last_err = type(exc).__name__
            if attempt < 2:
                await asyncio.sleep(0.25 * (2**attempt))

    logger.warning("Webhook delivery failed after retries (%s): %s", channel, last_err)
    return f"failed:{last_err}"


async def dispatch_alert(
    db: Session,
    *,
    title: str,
    message: str,
    severity: str = "high",
    incident: Incident | None = None,
    webhook_url: str = "",
    webhook_secret: str = "",
    settings: Settings | None = None,
) -> AlertRecord:
    """Persist an alert record and deliver to configured secure webhooks (DB + optional env)."""
    targets: list[tuple[str, str, str]] = []  # (channel, url, secret)
    sev_val = _SEV_RANK.get(severity.lower(), 1)

    db_hooks = list(
        db.scalars(select(WebhookConfig).where(WebhookConfig.is_active.is_(True))).all()
    )
    for wh in db_hooks:
        if sev_val >= _SEV_RANK.get(wh.min_severity.lower(), 1):
            try:
                plain_secret = decrypt_secret(wh.signing_secret, settings)
            except Exception as exc:
                logger.warning("Failed to decrypt webhook secret for '%s': %s", wh.name, exc)
                plain_secret = ""
            targets.append((wh.channel, wh.url, plain_secret))

    if webhook_url and not any(t[1] == webhook_url for t in targets):
        ch = "discord" if "discord" in webhook_url.lower() else "slack"
        secret = webhook_secret or (settings.alert_webhook_secret if settings else "")
        targets.append((ch, webhook_url, secret))

    channel = "internal"
    delivery_status = "recorded"
    if targets:
        statuses = []
        for ch, url, secret in targets:
            st = await _send_signed_webhook(
                url=url,
                channel=ch,
                secret=secret,
                severity=severity,
                title=title,
                message=message,
                settings=settings,
            )
            statuses.append(f"{ch}:{st}")
        channel = targets[0][0]
        delivery_status = statuses[0].split(":", 1)[1] if len(statuses) == 1 else ",".join(statuses)[:32]

    record = AlertRecord(
        incident_id=incident.id if incident else None,
        channel=channel,
        severity=severity,
        title=title[:220],
        message=message,
        delivery_status=delivery_status,
        created_at=datetime.now(timezone.utc),
    )
    db.add(record)
    if incident is not None:
        incident.last_alerted_at = datetime.now(timezone.utc)
    db.flush()
    return record
