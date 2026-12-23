"""High-throughput multi-service async ingestion with per-app API key auth & rate limiting."""

from collections import deque
from datetime import datetime, timezone
import hmac
import time
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey
from app.schemas import BatchIngestIn, IngestResponse, LogEventIn
from app.security import lookup_api_key, parse_allowed_services, parse_scopes

router = APIRouter(prefix="/api/v1", tags=["ingest"])


class _SlidingWindowRateLimiter:
    def __init__(self, limit_per_min: int) -> None:
        self.limit = limit_per_min
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, cost: int = 1) -> bool:
        if self.limit <= 0:
            return True
        now = time.monotonic()
        cutoff = now - 60.0
        bucket = self._hits.setdefault(key, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) + cost > self.limit:
            return False
        for _ in range(min(cost, 50)):
            bucket.append(now)
        return True


def _authenticate_ingest(
    request: Request,
    db: Session,
    x_api_key: str | None,
    events: list[LogEventIn],
) -> tuple[ApiKey | None, str]:
    """Validate API key (DB-managed per-app key or legacy static key) & service scope."""
    settings = request.app.state.settings
    raw_key = (x_api_key or "").strip()

    if raw_key:
        if settings.ingest_api_key and hmac.compare_digest(raw_key, settings.ingest_api_key):
            return None, "legacy-key"
        ak = lookup_api_key(db, raw_key)
        if ak is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid, expired, or revoked X-API-Key.",
            )
        scopes = parse_scopes(ak.scopes)
        if "ingest" not in scopes and "admin" not in scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="API key does not have 'ingest' scope.",
            )
        allowed = parse_allowed_services(ak.allowed_services_json)
        if allowed:
            for ev in events:
                if ev.service not in allowed:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=f"API key is not authorized to send telemetry for service '{ev.service}'.",
                    )
        ak.last_used_at = datetime.now(timezone.utc)
        ak.requests_count += len(events)
        db.commit()
        bucket = f"app:{ak.app_name}" if ak.app_name else f"key:{ak.id}"
        return ak, bucket

    if settings.require_ingest_api_key or settings.ingest_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header for ingestion.",
        )

    client_ip = request.client.host if request.client else "unknown"
    return None, f"ip:{client_ip}"


def _check_rate_limit(request: Request, bucket_key: str, cost: int) -> None:
    limiter: _SlidingWindowRateLimiter = request.app.state.rate_limiter
    if not limiter.allow(bucket_key, cost=cost):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Ingestion rate limit exceeded.",
        )


def _enrich_events(events: list[LogEventIn], api_key: ApiKey | None) -> list[dict]:
    enriched: list[dict] = []
    for ev in events:
        data = ev.model_dump(mode="json")
        if api_key is not None:
            data["api_key_id"] = api_key.id
            if not data.get("app_name"):
                data["app_name"] = api_key.app_name
        enriched.append(data)
    return enriched


@router.post("/ingest", response_model=IngestResponse, status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(
    payload: LogEventIn,
    request: Request,
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> IngestResponse:
    """Accept a single log/metric event and enqueue asynchronously (202 Accepted)."""
    ak, rate_bucket = _authenticate_ingest(request, db, x_api_key, [payload])
    _check_rate_limit(request, rate_bucket, cost=1)
    queue = request.app.state.queue
    enriched = _enrich_events([payload], ak)
    depth = await queue.enqueue_many(enriched)
    return IngestResponse(
        accepted=1,
        queue_backend=queue.backend_name,
        queue_depth=depth,
        batch_id=uuid.uuid4().hex[:12],
        services=[payload.service],
    )


@router.post("/ingest/batch", response_model=IngestResponse, status_code=status.HTTP_202_ACCEPTED)
async def ingest_batch(
    payload: BatchIngestIn,
    request: Request,
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> IngestResponse:
    """Accept up to 1,000 events across multiple services in one call (202 Accepted)."""
    ak, rate_bucket = _authenticate_ingest(request, db, x_api_key, payload.events)
    _check_rate_limit(request, rate_bucket, cost=len(payload.events))
    queue = request.app.state.queue
    enriched = _enrich_events(payload.events, ak)
    depth = await queue.enqueue_many(enriched)
    unique_services = sorted({ev.service for ev in payload.events})
    return IngestResponse(
        accepted=len(enriched),
        queue_backend=queue.backend_name,
        queue_depth=depth,
        batch_id=uuid.uuid4().hex[:12],
        services=unique_services,
    )
