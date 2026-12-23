# PulseOps v2 — Multi-Service Observability & Incident Root-Cause Platform

[![CI](https://github.com/Tushar-Jain07/PulseOps/actions/workflows/ci.yml/badge.svg)](https://github.com/Tushar-Jain07/PulseOps/actions)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-Async%20Ingestion-009688?logo=fastapi&logoColor=white)](app/main.py)
[![Tests](https://img.shields.io/badge/pytest-27%20passed-22c55e)](tests/)

A self-hosted, multi-service observability and incident intelligence platform built with **FastAPI**, **SQLAlchemy 2.0**, **Redis / async queues**, **scikit-learn Isolation Forest**, a **zero-dependency Python SDK**, **per-app API key auth**, **RBAC & SSRF-safe webhooks**, and a live dark-mode dashboard.

---

## Architecture

```mermaid
flowchart LR
    SDK["Python SDK / Microservices"] -->|X-API-Key + Batch Ingest| API["FastAPI API (Auth, RBAC, Rate Limit)"]
    Sim["Chaos Traffic Simulator"] --> API
    API -->|202 Accepted| Q["Ingestion Queue (Redis or AsyncMemoryQueue)"]
    Q -->|Micro-batch Drain| W["Background Async Worker"]
    W --> SR["Auto Service Registry"]
    W --> C["Stack-Trace Normalizer & SHA-256 Clustering"]
    W --> DB[("SQLite WAL / PostgreSQL")]
    W --> RET["Data Retention Pruner (Age + Max Rows)"]
    W --> A["Hybrid Anomaly Detector (Z-Score + SLA + IsolationForest)"]
    C --> RCA["Grounded RCA Engine (Local Evidence + Optional LLM)"]
    A --> RCA
    RCA --> AL["Secure Alert Dispatcher (SSRF Guard + HMAC-SHA256)"]
    DB --> UI["Real-Time Multi-Service Dashboard (Services, Keys, Retention, Security)"]
    API --> PM["Prometheus /metrics & /health /ready"]
```

---

## What's New in v2

1. **Python SDK Integration (`pulseops_sdk/`):** Zero-dependency SDK with background batching, `atexit` flush, auto service registration, `@client.trace(...)` decorator, `capture_exception()`, and one-line **`PulseOpsMiddleware`** for FastAPI/Starlette. See [examples/sdk_demo.py](examples/sdk_demo.py).
2. **Multi-Service Support:** Multiple apps/services ship telemetry independently tagged with `service`, `app_name`, `environment`, and `api_key_id`, with live per-service filtering across KPIs, charts, incidents, endpoints, anomalies, and logs.
3. **API Key Management (`/api/v1/keys`):** Per-application credentials stored as **SHA-256 hashes** (plaintext shown once), with scopes (`ingest`, `read`, `admin`), optional `allowed_services` restriction, expiration, **rotate**, and **revoke** endpoints + UI.
4. **Automatic Service Registration (`/api/v1/services`):** Newly connected services are automatically discovered on first event or registered explicitly via the SDK, tracking status (`online`/`degraded`/`stale`), version, SDK version, event count, error rate, avg latency, and open incidents.
5. **Configurable Data Retention (`/api/v1/admin/retention`):** Live-editable `retention_days`, `max_events` row cap, `cleanup_interval_minutes`, and `prune_resolved_incidents_days` with automatic background pruning + manual **Prune Now** trigger.
6. **Deployment Security:**
   - Optional **Authentication & RBAC** (`AUTH_ENABLED=true`, `admin`/`viewer` roles, `scrypt` password hashing, HMAC-signed Bearer/HttpOnly session cookies, audit logging).
   - **Secure Webhooks:** SSRF protection blocking loopback/private/metadata IPs, optional HTTPS-only & host allowlist, and **HMAC-SHA256 payload signatures** (`X-PulseOps-Signature`).
   - Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS in prod) and explicit CORS allowlist.

---

## Python SDK Quickstart

```python
from pulseops_sdk import PulseOpsClient, PulseOpsMiddleware

telemetry = PulseOpsClient(
    endpoint="http://127.0.0.1:8000",
    api_key="po_live_your_key_here",
    service="billing-api",
    app_name="ecommerce-suite",
    environment="prod",
    version="1.2.0",
)

# 1. Manual telemetry event
telemetry.log("/charges", method="POST", status_code=200, latency_ms=42.5)

# 2. Automatic timing & exception capture decorator
@telemetry.trace("/jobs/reconcile")
def reconcile():
    ...

# 3. FastAPI / Starlette one-line middleware
app.add_middleware(PulseOpsMiddleware, client=telemetry)
```

---

## Benchmark & Evaluation Results

Measured locally via `python scripts/evaluate.py` (Python 3.13, SQLite WAL, in-process async queue):

| Metric | Result | Notes |
| --- | ---: | --- |
| **Error Clustering Noise Reduction** | **98.02%** | 202 noisy error events collapsed into 4 unique incidents |
| **Anomaly Detection Precision / Recall** | **1.00 / 1.00** | 6 labeled outage & healthy scenarios (avg compute: **89.2 ms**) |
| **Grounded RCA Accuracy** | **100.0%** | Correctly classified DB, 500 exception, and OOM scenarios |
| **RCA Citation Grounding** | **100.0%** | Every summary cites verified `[log#id]` evidence rows |
| **Queue Enqueue Throughput** | **1,121,957 events/s** | 1,000 events enqueued in 0.89 ms (`AsyncMemoryQueue`) |
| **Worker Persistence Throughput** | **1,801 events/s** | Persist + auto-register services + cluster + RCA into SQLite WAL |

---

## Quickstart

```powershell
# Local zero-dependency run
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** (no login in default demo mode). Navigate between **Live Telemetry**, **Services**, **API Keys & SDK**, and **Retention & Security**.

### Production Mode (Hardened)

```bash
cp .env.example .env
# Set AUTH_ENABLED=true, ADMIN_PASSWORD, SESSION_SECRET, REQUIRE_INGEST_API_KEY=true, WEBHOOK_REQUIRE_HTTPS=true
docker compose up --build
```

---

## Key API Endpoints

| Area | Method & Endpoint | Purpose |
| --- | --- | --- |
| Ingest | `POST /api/v1/ingest`, `/ingest/batch` | Async telemetry ingestion (`202 Accepted`, per-app `X-API-Key`) |
| Telemetry | `GET /api/v1/overview`, `/timeseries`, `/endpoints`, `/logs` | Metrics with optional `?service=<name>` filtering |
| Incidents | `GET /api/v1/incidents`, `/{id}/rca`, `POST /{id}/ack`, `/{id}/resolve` | Clustered incidents & grounded RCA |
| Services | `GET /api/v1/services`, `POST /register`, `DELETE /{name}` | Auto-discovered & explicit service registry |
| API Keys | `GET/POST /api/v1/keys`, `POST /{id}/rotate`, `DELETE /{id}` | SHA-256 hashed credentials, scopes, rotation, revocation |
| Retention | `GET/PUT /api/v1/admin/retention`, `POST /prune` | Configure age/row-cap retention & manual prune |
| Security | `GET /api/v1/auth/status`, `POST /auth/login`, `/admin/users`, `/admin/webhooks`, `/admin/audit` | Auth/RBAC, SSRF-safe HMAC webhooks, audit trail |
| Ops | `GET /health`, `/ready`, `/metrics` | Liveness, readiness, Prometheus metrics |

---

## Testing & Load Testing

```bash
pytest -v                       # 27 unit, integration, SDK, chaos & hardening tests
python scripts/evaluate.py      # Evaluation & throughput benchmarks
python examples/sdk_demo.py     # Demo external service shipping via Python SDK
locust -f loadtest/locustfile.py --host http://127.0.0.1:8000 --headless -u 40 -r 10 -t 30s
```

---

## Resume Bullets

- *Built **PulseOps v2**, a multi-service Python/FastAPI observability platform with a zero-dependency **Python SDK** (batched shipping, auto service registration, ASGI middleware) and Redis/async queue ingestion (**1,800+ events/s** worker persistence, **<1 ms** batch enqueue).*
- *Reduced alert noise by **98.0%** (202 errors → 4 incidents) via stack-trace normalization and SHA-256 fingerprinting; implemented hybrid anomaly detection (z-score, SLA, `scikit-learn` Isolation Forest) with **1.00 precision / recall** and **100%** citation-grounded RCA.*
- *Engineered production security controls: **SHA-256 hashed per-app API keys** with service scoping/rotation/revocation, **RBAC** (`scrypt` + HMAC sessions), **SSRF-guarded HMAC-signed webhooks**, audit logging, and configurable **automated data retention pruning**.*
