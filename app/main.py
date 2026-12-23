"""PulseOps FastAPI entrypoint with security headers, RBAC, multi-service APIs & live UI."""

from contextlib import asynccontextmanager
import json
import logging
from pathlib import Path
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select, text

from app.api import admin, alerts, dashboard, incidents, ingest, keys, services, simulator
from app.api.ingest import _SlidingWindowRateLimiter
from app.config import Settings, get_settings
from app.database import configure_database, get_session_factory, init_db, session_scope
from app.models import Incident, LogEvent, RegisteredService
from app.queue import create_ingestion_queue
from app.retention import get_or_create_policy
from app.security import seed_default_admin
from app.simulator import TrafficSimulator
from app.worker import IngestionWorker

BASE_DIR = Path(__file__).resolve().parent

_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="8" fill="#0b0f17"/>'
    '<circle cx="16" cy="16" r="8" fill="#38bdf8"/>'
    "</svg>"
)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        return json.dumps(payload)


def _configure_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger("pulseops")
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def create_app(settings_override: Settings | None = None) -> FastAPI:
    cfg = settings_override or get_settings()
    _configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configure_database(cfg.database_url)
        init_db()
        with session_scope() as db:
            get_or_create_policy(db, cfg)
            seed_default_admin(db, cfg)

        queue = await create_ingestion_queue(
            redis_url=cfg.redis_url,
            redis_key=cfg.redis_queue_key,
            max_size=cfg.queue_max_size,
        )
        worker = IngestionWorker(queue=queue, settings=cfg)
        sim = TrafficSimulator(queue=queue, settings=cfg)

        app.state.settings = cfg
        app.state.queue = queue
        app.state.worker = worker
        app.state.simulator = sim
        app.state.rate_limiter = _SlidingWindowRateLimiter(cfg.ingest_rate_limit_per_min)

        if cfg.seed_historical_events:
            await sim.seed_baseline_if_empty()

        worker.start()
        if cfg.enable_simulator:
            sim.start()

        try:
            yield
        finally:
            await sim.stop()
            await worker.stop()

    app = FastAPI(
        title="PulseOps — Multi-Service Observability & Incident Platform",
        version="2.0.0",
        description=(
            "Self-hosted async log ingestion, Python SDK, per-app API key management, "
            "auto service registration, configurable data retention, RBAC security, "
            "error clustering, hybrid anomaly detection, and grounded RCA."
        ),
        lifespan=lifespan,
    )

    if cfg.parsed_cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.parsed_cors_origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID"],
        )

    @app.middleware("http")
    async def request_context_and_security_middleware(request: Request, call_next):
        req_id = request.headers.get("X-Request-ID", uuid.uuid4().hex[:12])
        start = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if cfg.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    app.include_router(ingest.router)
    app.include_router(dashboard.router)
    app.include_router(incidents.router)
    app.include_router(alerts.router)
    app.include_router(simulator.router)
    app.include_router(keys.router)
    app.include_router(services.router)
    app.include_router(admin.router)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(content=_FAVICON_SVG, media_type="image/svg+xml")

    @app.get("/", include_in_schema=False)
    def serve_dashboard():
        return FileResponse(BASE_DIR / "templates" / "index.html")

    @app.get("/health", tags=["ops"])
    def health() -> dict:
        return {"status": "ok", "service": "pulseops", "version": "2.0.0"}

    @app.get("/ready", tags=["ops"])
    async def ready(request: Request) -> dict:
        db = get_session_factory()()
        try:
            db.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            db_ok = False
        finally:
            db.close()
        q_depth = await request.app.state.queue.depth()
        return {
            "ready": db_ok,
            "database": "ok" if db_ok else "error",
            "queue_backend": request.app.state.queue.backend_name,
            "queue_depth": q_depth,
            "auth_enabled": cfg.auth_enabled,
        }

    @app.get("/metrics", response_class=PlainTextResponse, tags=["ops"])
    async def prometheus_metrics(request: Request) -> str:
        db = get_session_factory()()
        try:
            total_logs = db.scalar(select(func.count(LogEvent.id))) or 0
            open_inc = db.scalar(select(func.count(Incident.id)).where(Incident.status == "open")) or 0
            total_inc = db.scalar(select(func.count(Incident.id))) or 0
            svc_count = db.scalar(select(func.count(RegisteredService.id))) or 0
        finally:
            db.close()
        q_depth = await request.app.state.queue.depth()
        processed = request.app.state.worker.processed_total
        lines = [
            "# HELP pulseops_events_total Total log events stored.",
            "# TYPE pulseops_events_total counter",
            f"pulseops_events_total {total_logs}",
            "# HELP pulseops_worker_processed_total Events processed by background worker.",
            "# TYPE pulseops_worker_processed_total counter",
            f"pulseops_worker_processed_total {processed}",
            "# HELP pulseops_queue_depth Current ingestion queue depth.",
            "# TYPE pulseops_queue_depth gauge",
            f"pulseops_queue_depth {q_depth}",
            "# HELP pulseops_incidents_open Current open incidents.",
            "# TYPE pulseops_incidents_open gauge",
            f"pulseops_incidents_open {open_inc}",
            "# HELP pulseops_incidents_total Total clustered incidents.",
            "# TYPE pulseops_incidents_total counter",
            f"pulseops_incidents_total {total_inc}",
            "# HELP pulseops_services_registered Total registered services.",
            "# TYPE pulseops_services_registered gauge",
            f"pulseops_services_registered {svc_count}",
        ]
        return "\n".join(lines) + "\n"

    return app


app = create_app()
