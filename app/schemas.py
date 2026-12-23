"""Pydantic v2 request and response schemas."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class LogEventIn(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    service: str = Field(..., min_length=1, max_length=80)
    app_name: str = Field(default="", max_length=80)
    environment: str = Field(default="default", max_length=32)
    endpoint: str = Field(..., min_length=1, max_length=160)
    method: str = Field(default="GET", max_length=12)
    status_code: int = Field(..., ge=100, le=599)
    latency_ms: float = Field(..., ge=0.0, le=120000.0)
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    message: str = Field(default="", max_length=4000)
    stack_trace: str | None = Field(default=None, max_length=16000)
    trace_id: str = Field(default="", max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BatchIngestIn(BaseModel):
    events: list[LogEventIn] = Field(..., min_length=1, max_length=1000)


class IngestResponse(BaseModel):
    accepted: int
    queue_backend: str
    queue_depth: int
    batch_id: str
    services: list[str] = Field(default_factory=list)


class LogEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    service: str
    app_name: str = ""
    environment: str = "default"
    api_key_id: int | None = None
    endpoint: str
    method: str
    status_code: int
    latency_ms: float
    level: str
    message: str
    stack_trace: str | None = None
    trace_id: str
    fingerprint: str | None = None
    incident_id: int | None = None


class CitationOut(BaseModel):
    log_id: int
    timestamp: str
    service: str
    endpoint: str
    status_code: int
    latency_ms: float
    excerpt: str


class RCAReportOut(BaseModel):
    incident_id: int
    summary: str
    root_cause_hypothesis: str
    recommended_actions: list[str]
    source: str
    confidence: float
    citations: list[CitationOut]


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    fingerprint: str
    title: str
    service: str
    endpoint: str
    kind: str
    severity: str
    status: str
    normalized_signature: str
    sample_message: str
    sample_stack_trace: str | None = None
    occurrence_count: int
    affected_endpoints: list[str] = Field(default_factory=list)
    rca_summary: str | None = None
    rca_source: str
    rca_confidence: float
    citations: list[CitationOut] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime
    resolved_at: datetime | None = None


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int | None
    channel: str
    severity: str
    title: str
    message: str
    delivery_status: str
    created_at: datetime


class AnomalyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    detected_at: datetime
    service: str
    detector: str
    metric_name: str
    observed_value: float
    baseline_value: float
    score: float
    severity: str
    summary: str
    incident_id: int | None


class OutageRequest(BaseModel):
    outage_type: Literal["db_slowdown", "spike_500", "memory_leak"]
    service: str | None = None
    duration_seconds: int = Field(default=60, ge=5, le=600)


class BurstRequest(BaseModel):
    count: int = Field(default=50, ge=1, le=500)
    outage_type: Literal["healthy", "db_slowdown", "spike_500", "memory_leak"] = "spike_500"
    service: str | None = None


class EndpointStatOut(BaseModel):
    service: str
    endpoint: str
    method: str
    requests: int
    errors: int
    error_rate: float
    p50_ms: float
    p95_ms: float
    p99_ms: float


class TimeseriesPointOut(BaseModel):
    bucket: str
    requests: int
    errors: int
    error_rate: float
    p50_ms: float
    p95_ms: float
    p99_ms: float


class OverviewOut(BaseModel):
    window_minutes: int
    service_filter: str | None = None
    total_events: int
    total_error_events: int
    requests_per_sec: float
    error_rate: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    open_incidents: int
    total_incidents: int
    noise_reduction_pct: float
    anomalies_recent: int
    services_count: int = 0
    queue_backend: str
    queue_depth: int
    processed_total: int
    simulator_running: bool
    active_outages: list[dict[str, Any]]


# --- API Key Management ---
class ApiKeyCreateIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    app_name: str = Field(..., min_length=1, max_length=80)
    scopes: list[Literal["ingest", "read", "admin"]] = Field(default_factory=lambda: ["ingest"])
    allowed_services: list[str] = Field(default_factory=list)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class ApiKeyOut(BaseModel):
    id: int
    name: str
    app_name: str
    key_prefix: str
    scopes: list[str]
    allowed_services: list[str]
    is_active: bool
    requests_count: int
    created_at: datetime
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None


class ApiKeyCreatedOut(ApiKeyOut):
    api_key: str  # Returned ONCE on creation / rotation only


# --- Service Registry ---
class ServiceRegisterIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    app_name: str = Field(default="", max_length=80)
    environment: str = Field(default="prod", max_length=32)
    version: str = Field(default="1.0.0", max_length=40)
    sdk_version: str = Field(default="", max_length=40)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ServiceOut(BaseModel):
    id: int
    name: str
    app_name: str
    environment: str
    version: str
    sdk_version: str
    auto_registered: bool
    status: str
    event_count: int
    error_count: int
    error_rate: float
    avg_latency_ms: float
    open_incidents: int
    metadata: dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime
    last_seen: datetime


# --- Data Retention ---
class RetentionPolicyIn(BaseModel):
    retention_days: int = Field(..., ge=1, le=3650)
    max_events: int = Field(default=250000, ge=100, le=50_000_000)
    cleanup_interval_minutes: int = Field(default=15, ge=1, le=1440)
    prune_resolved_incidents_days: int = Field(default=90, ge=1, le=3650)


class RetentionPolicyOut(RetentionPolicyIn):
    last_pruned_at: datetime | None = None
    last_pruned_deleted: int = 0
    stored_events: int = 0
    oldest_event_at: datetime | None = None
    updated_at: datetime


class RetentionPruneResultOut(BaseModel):
    deleted_logs: int
    deleted_anomalies: int
    deleted_alerts: int
    deleted_incidents: int
    total_deleted: int
    remaining_logs: int
    pruned_at: datetime


# --- Deployment Security: Auth, RBAC, Webhooks, Audit ---
class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    role: str
    expires_at: str


class AuthStatusOut(BaseModel):
    auth_enabled: bool
    authenticated: bool
    username: str
    role: str
    allowed_apps: list[str] = Field(default_factory=list)
    require_ingest_api_key: bool
    webhook_require_https: bool
    cors_origins: list[str]


class UserCreateIn(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=8, max_length=256)
    role: Literal["admin", "viewer"] = "viewer"
    allowed_apps: list[str] = Field(default_factory=list)


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    allowed_apps: list[str] = Field(default_factory=list)
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class SecretRotationOut(BaseModel):
    rotated_count: int
    skipped_count: int
    active_key_slots: int


class WebhookConfigIn(BaseModel):
    name: str = Field(default="primary", min_length=2, max_length=80)
    url: str = Field(..., min_length=8, max_length=512)
    channel: Literal["slack", "discord", "generic"] = "slack"
    signing_secret: str = Field(default="", max_length=128)
    min_severity: Literal["medium", "high", "critical"] = "medium"
    is_active: bool = True


class WebhookConfigOut(BaseModel):
    id: int
    name: str
    url: str
    channel: str
    has_secret: bool
    min_severity: str
    is_active: bool
    updated_at: datetime


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    actor: str
    action: str
    resource: str
    detail: str
    ip_address: str
    created_at: datetime
