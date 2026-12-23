"""Application settings loaded from environment variables or .env file."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PulseOps"
    environment: str = "dev"
    log_level: str = "INFO"

    # Persistence (SQLite by default for zero-dependency local dev; Postgres in prod)
    database_url: str = "sqlite:///./pulseops.db"

    # Optional Redis list queue (leave empty to use high-speed in-process async queue)
    redis_url: str = ""
    redis_queue_key: str = "pulseops:ingest:queue"

    # API key management & ingestion auth
    ingest_api_key: str = ""  # Optional legacy static key (still supported)
    require_ingest_api_key: bool = False
    ingest_rate_limit_per_min: int = 12000

    # Deployment security & RBAC
    auth_enabled: bool = False
    admin_username: str = "admin"
    admin_password: str = ""
    session_secret: str = ""
    encryption_key: str = ""  # Optional Fernet key (or passphrase derived via SHA-256) for webhook secrets at rest
    session_ttl_hours: int = 24
    cors_origins: str = ""  # Comma-separated explicit origins (empty = same-origin only)

    # Data retention defaults (can be updated live via /api/v1/admin/retention)
    retention_days: int = 30
    retention_max_events: int = 250000
    retention_cleanup_interval_minutes: int = 15
    prune_resolved_incidents_days: int = 90

    # Async worker tuning
    queue_max_size: int = 10000
    worker_batch_size: int = 120
    worker_flush_interval_ms: int = 350

    # Anomaly detection tuning
    anomaly_window_seconds: int = 60
    error_rate_THRESHOLD: float = 0.12
    p95_latency_threshold_ms: float = 650.0
    anomaly_zscore_threshold: float = 2.5
    min_events_for_anomaly: int = 10
    enable_isolation_forest: bool = True

    # Secure webhook alerting
    alert_webhook_url: str = ""
    alert_webhook_secret: str = ""
    webhook_require_https: bool = False
    webhook_allow_private_ips: bool = False
    webhook_allowed_hosts: str = ""  # Optional comma-separated host allowlist
    alert_cooldown_seconds: int = 60

    # Live traffic simulator for instant demos
    enable_simulator: bool = True
    simulator_interval_ms: int = 350
    seed_historical_events: bool = True

    # Optional OpenAI LLM enrichment for grounded RCA
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"

    @property
    def error_rate_threshold(self) -> float:
        return self.error_rate_THRESHOLD

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"prod", "production"}

    @property
    def parsed_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def parsed_webhook_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.webhook_allowed_hosts.split(",") if h.strip()}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
