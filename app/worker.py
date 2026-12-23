"""Background async worker: drains queue, registers services, clusters errors, prunes old data."""

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerts import dispatch_alert, should_send_alert
from app.anomaly import MetricSample, detect_service_anomalies, split_windows
from app.clustering import build_error_fingerprint, is_error_event
from app.config import Settings
from app.database import session_scope
from app.models import AnomalyEvent, Incident, LogEvent
from app.queue import IngestionQueue
from app.rca import EvidenceLog, generate_grounded_rca
from app.retention import get_or_create_policy, prune_expired_data
from app.services import upsert_service_stats

logger = logging.getLogger("pulseops.worker")


def _parse_ts(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, str):
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _severity_for_error(status_code: int, count: int) -> str:
    if status_code >= 503 or count >= 15:
        return "critical"
    if status_code >= 500 or count >= 5:
        return "high"
    return "medium"


async def process_event_batch(
    events: list[dict[str, Any]],
    settings: Settings,
    *,
    run_anomaly_check: bool = True,
) -> dict[str, int]:
    """Persist a batch of log dicts, auto-register services, cluster errors, update RCA & alerts."""
    if not events:
        return {"persisted": 0, "incidents_touched": 0, "anomalies": 0, "alerts": 0}

    touched_incident_ids: set[int] = set()
    alerts_sent = 0
    anomalies_created = 0

    with session_scope() as db:
        error_incidents: dict[int, Incident] = {}
        svc_rollups: dict[str, dict[str, Any]] = {}

        for raw in events:
            ts = _parse_ts(raw.get("timestamp"))
            service = str(raw.get("service", "unknown"))[:80]
            app_name = str(raw.get("app_name", ""))[:80]
            environment = str(raw.get("environment", "default"))[:32]
            api_key_id = raw.get("api_key_id")
            endpoint = str(raw.get("endpoint", "/"))[:160]
            method = str(raw.get("method", "GET"))[:12].upper()
            status_code = int(raw.get("status_code", 200))
            latency_ms = float(raw.get("latency_ms", 0.0))
            level = str(raw.get("level", "INFO"))[:16].upper()
            message = str(raw.get("message", ""))
            stack_trace = raw.get("stack_trace")
            trace_id = str(raw.get("trace_id", ""))[:64]
            metadata = raw.get("metadata") or {}
            is_err = is_error_event(status_code, level)

            # Accumulate per-service stats for auto-registration
            roll = svc_rollups.setdefault(
                service,
                {
                    "app_name": app_name,
                    "environment": environment,
                    "api_key_id": api_key_id,
                    "sdk_version": str(metadata.get("sdk_version", "")),
                    "version": str(metadata.get("service_version", "")),
                    "events": 0,
                    "errors": 0,
                    "latency_sum": 0.0,
                    "last_seen": ts,
                },
            )
            roll["events"] += 1
            if is_err:
                roll["errors"] += 1
            roll["latency_sum"] += latency_ms
            if ts > roll["last_seen"]:
                roll["last_seen"] = ts
            if app_name:
                roll["app_name"] = app_name
            if environment and environment != "default":
                roll["environment"] = environment
            if api_key_id is not None:
                roll["api_key_id"] = api_key_id

            fingerprint: str | None = None
            incident: Incident | None = None

            if is_err:
                fingerprint, sig, title = build_error_fingerprint(
                    service=service,
                    status_code=status_code,
                    message=message,
                    stack_trace=stack_trace,
                )
                incident = db.scalar(select(Incident).where(Incident.fingerprint == fingerprint))
                if incident is None:
                    incident = Incident(
                        fingerprint=fingerprint,
                        title=title,
                        service=service,
                        endpoint=endpoint,
                        kind="error_cluster",
                        severity=_severity_for_error(status_code, 1),
                        status="open",
                        normalized_signature=sig,
                        sample_message=message[:1000],
                        sample_stack_trace=stack_trace,
                        occurrence_count=1,
                        affected_endpoints=json.dumps([endpoint]),
                        first_seen=ts,
                        last_seen=ts,
                    )
                    db.add(incident)
                    db.flush()
                else:
                    incident.occurrence_count += 1
                    incident.last_seen = max(
                        incident.last_seen
                        if incident.last_seen.tzinfo
                        else incident.last_seen.replace(tzinfo=timezone.utc),
                        ts,
                    )
                    if incident.status == "resolved":
                        incident.status = "open"
                        incident.resolved_at = None
                    try:
                        eps = set(json.loads(incident.affected_endpoints or "[]"))
                    except json.JSONDecodeError:
                        eps = set()
                    if endpoint not in eps and len(eps) < 12:
                        eps.add(endpoint)
                        incident.affected_endpoints = json.dumps(sorted(eps))
                    incident.severity = _severity_for_error(status_code, incident.occurrence_count)
                    if stack_trace and not incident.sample_stack_trace:
                        incident.sample_stack_trace = stack_trace

                touched_incident_ids.add(incident.id)
                error_incidents[incident.id] = incident

            ev = LogEvent(
                timestamp=ts,
                service=service,
                app_name=app_name,
                environment=environment,
                api_key_id=api_key_id,
                endpoint=endpoint,
                method=method,
                status_code=status_code,
                latency_ms=latency_ms,
                level=level,
                message=message,
                stack_trace=stack_trace,
                trace_id=trace_id,
                metadata_json=json.dumps(metadata, default=str),
                fingerprint=fingerprint,
                incident_id=incident.id if incident else None,
            )
            db.add(ev)

        # Auto-discover / update registered services
        for svc_name, roll in svc_rollups.items():
            upsert_service_stats(
                db,
                name=svc_name,
                app_name=roll["app_name"],
                environment=roll["environment"],
                version=roll["version"],
                sdk_version=roll["sdk_version"],
                api_key_id=roll["api_key_id"],
                events_added=roll["events"],
                errors_added=roll["errors"],
                latency_sum=roll["latency_sum"],
                seen_at=roll["last_seen"],
                auto_registered=True,
            )

        db.flush()

        # Refresh grounded RCA and emit deduplicated alerts for touched incidents
        for inc_id, inc in error_incidents.items():
            recent_ev_rows = db.scalars(
                select(LogEvent)
                .where(LogEvent.incident_id == inc_id)
                .order_by(LogEvent.timestamp.desc())
                .limit(20)
            ).all()
            evidence = [
                EvidenceLog(
                    id=r.id,
                    timestamp=(
                        r.timestamp if r.timestamp.tzinfo else r.timestamp.replace(tzinfo=timezone.utc)
                    ).isoformat(),
                    service=r.service,
                    endpoint=r.endpoint,
                    status_code=r.status_code,
                    latency_ms=r.latency_ms,
                    level=r.level,
                    message=r.message,
                    stack_trace=r.stack_trace,
                )
                for r in recent_ev_rows
            ]
            rca = await generate_grounded_rca(
                incident_id=inc.id,
                service=inc.service,
                title=inc.title,
                events=evidence,
                kind=inc.kind,
                openai_api_key=settings.openai_api_key,
                openai_model=settings.openai_model,
            )
            inc.rca_summary = rca["summary"]
            inc.rca_source = rca["source"]
            inc.rca_confidence = rca["confidence"]
            inc.rca_citations_json = json.dumps(rca["citations"])

            if should_send_alert(inc, settings.alert_cooldown_seconds):
                await dispatch_alert(
                    db,
                    title=f"Incident #{inc.id}: {inc.title}",
                    message=f"{rca['summary']}\nHypothesis: {rca['root_cause_hypothesis']}",
                    severity=inc.severity,
                    incident=inc,
                    webhook_url=settings.alert_webhook_url,
                    webhook_secret=settings.alert_webhook_secret,
                    settings=settings,
                )
                alerts_sent += 1

        if run_anomaly_check:
            anomalies_created, extra_alerts = await _run_anomaly_detection(db, settings)
            alerts_sent += extra_alerts

    return {
        "persisted": len(events),
        "incidents_touched": len(touched_incident_ids),
        "anomalies": anomalies_created,
        "alerts": alerts_sent,
    }


async def _run_anomaly_detection(db: Session, settings: Settings) -> tuple[int, int]:
    b_start, r_start, now = split_windows(window_seconds=settings.anomaly_window_seconds)
    rows = db.execute(
        select(
            LogEvent.timestamp,
            LogEvent.service,
            LogEvent.latency_ms,
            LogEvent.status_code,
            LogEvent.level,
        ).where(LogEvent.timestamp >= b_start)
    ).all()

    recent_samples: list[MetricSample] = []
    baseline_samples: list[MetricSample] = []
    for ts, svc, lat, code, lvl in rows:
        ts_utc = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        sample = MetricSample(
            timestamp=ts_utc,
            service=svc,
            latency_ms=float(lat),
            status_code=int(code),
            level=str(lvl),
        )
        if ts_utc >= r_start:
            recent_samples.append(sample)
        else:
            baseline_samples.append(sample)

    findings = detect_service_anomalies(
        recent_samples,
        baseline_samples,
        error_rate_threshold=settings.error_rate_threshold,
        p95_latency_threshold_ms=settings.p95_latency_threshold_ms,
        zscore_threshold=settings.anomaly_zscore_threshold,
        min_events=settings.min_events_for_anomaly,
        use_isolation_forest=settings.enable_isolation_forest,
    )

    created = 0
    alerts_sent = 0
    for f in findings:
        fp = hashlib.sha256(f"anomaly|{f.service}|{f.metric_name}".encode()).hexdigest()[:24]
        inc = db.scalar(select(Incident).where(Incident.fingerprint == fp))
        if inc is None:
            inc = Incident(
                fingerprint=fp,
                title=f"{f.service}: {f.metric_name.replace('_', ' ').title()} Anomaly",
                service=f.service,
                endpoint="service-wide",
                kind="anomaly_latency" if "latency" in f.metric_name else "anomaly_metric",
                severity=f.severity,
                status="open",
                normalized_signature=f"anomaly|{f.service}|{f.metric_name}",
                sample_message=f.summary,
                occurrence_count=1,
                affected_endpoints=json.dumps(["*"]),
                first_seen=now,
                last_seen=now,
            )
            db.add(inc)
            db.flush()
        else:
            inc.last_seen = now
            inc.occurrence_count += 1
            inc.sample_message = f.summary
            inc.severity = f.severity
            if inc.status == "resolved":
                inc.status = "open"
                inc.resolved_at = None

        recent_ev = db.scalar(
            select(AnomalyEvent)
            .where(
                AnomalyEvent.service == f.service,
                AnomalyEvent.metric_name == f.metric_name,
            )
            .order_by(AnomalyEvent.detected_at.desc())
            .limit(1)
        )
        should_record = True
        if recent_ev is not None:
            det = recent_ev.detected_at
            if det.tzinfo is None:
                det = det.replace(tzinfo=timezone.utc)
            if (now - det).total_seconds() < 30:
                should_record = False

        if should_record:
            anom = AnomalyEvent(
                detected_at=now,
                service=f.service,
                detector=f.detector,
                metric_name=f.metric_name,
                observed_value=f.observed_value,
                baseline_value=f.baseline_value,
                score=f.score,
                severity=f.severity,
                summary=f.summary,
                incident_id=inc.id,
            )
            db.add(anom)
            created += 1

            ev_rows = db.scalars(
                select(LogEvent)
                .where(LogEvent.service == f.service, LogEvent.timestamp >= r_start)
                .order_by(LogEvent.latency_ms.desc())
                .limit(12)
            ).all()
            evidence = [
                EvidenceLog(
                    id=r.id,
                    timestamp=(
                        r.timestamp if r.timestamp.tzinfo else r.timestamp.replace(tzinfo=timezone.utc)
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
            rca = await generate_grounded_rca(
                incident_id=inc.id,
                service=inc.service,
                title=inc.title,
                events=evidence,
                kind=inc.kind,
                openai_api_key=settings.openai_api_key,
                openai_model=settings.openai_model,
            )
            inc.rca_summary = f"{f.summary} {rca['summary']}"
            inc.rca_source = rca["source"]
            inc.rca_confidence = rca["confidence"]
            inc.rca_citations_json = json.dumps(rca["citations"])

            if should_send_alert(inc, settings.alert_cooldown_seconds, now=now):
                await dispatch_alert(
                    db,
                    title=f"Anomaly Alert [{f.detector}]: {f.service}",
                    message=f.summary,
                    severity=f.severity,
                    incident=inc,
                    webhook_url=settings.alert_webhook_url,
                    webhook_secret=settings.alert_webhook_secret,
                    settings=settings,
                )
                alerts_sent += 1

    return created, alerts_sent


class IngestionWorker:
    """Async background loop draining IngestionQueue and running periodic retention pruning."""

    def __init__(self, queue: IngestionQueue, settings: Settings) -> None:
        self.queue = queue
        self.settings = settings
        self.processed_total = 0
        self._task: asyncio.Task | None = None
        self._stop_event = asyncio.Event()
        self._last_anomaly_check = 0.0
        self._last_retention_check = 0.0

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop_event.clear()
            self._task = asyncio.create_task(self._run(), name="pulseops-worker")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def _maybe_prune_retention(self, now_mono: float) -> None:
        if (now_mono - self._last_retention_check) < 60.0:
            return
        self._last_retention_check = now_mono
        try:
            with session_scope() as db:
                policy = get_or_create_policy(db, self.settings)
                interval_s = max(60, policy.cleanup_interval_minutes * 60)
                if policy.last_pruned_at is not None:
                    last = policy.last_pruned_at
                    if last.tzinfo is None:
                        last = last.replace(tzinfo=timezone.utc)
                    if (datetime.now(timezone.utc) - last).total_seconds() < interval_s:
                        return
                prune_expired_data(db, self.settings)
        except Exception as exc:
            logger.warning("Scheduled retention prune failed: %s", exc)

    async def _run(self) -> None:
        logger.info("PulseOps ingestion worker started (backend=%s)", self.queue.backend_name)
        timeout_s = max(0.1, self.settings.worker_flush_interval_ms / 1000.0)
        while not self._stop_event.is_set():
            try:
                now_mono = asyncio.get_running_loop().time()
                self._maybe_prune_retention(now_mono)

                batch = await self.queue.dequeue_batch(
                    max_items=self.settings.worker_batch_size,
                    timeout_s=timeout_s,
                )
                if not batch:
                    continue
                run_anom = (now_mono - self._last_anomaly_check) >= 2.5
                if run_anom:
                    self._last_anomaly_check = now_mono
                stats = await process_event_batch(
                    batch, self.settings, run_anomaly_check=run_anom
                )
                self.processed_total += stats["persisted"]
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.exception("Worker batch error: %s", exc)
                await asyncio.sleep(0.5)
