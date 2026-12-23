"""Tests for v2 features: API keys, multi-service auto-registration, retention, RBAC, webhooks & SDK."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import time

from fastapi.testclient import TestClient

from app.config import Settings
from app.database import session_scope
from app.main import create_app
from app.models import LogEvent
from app.security import sign_webhook_payload, validate_webhook_url
from pulseops_sdk import PulseOpsClient
import pytest


def _wait_processed(client, min_total: int, timeout_s: float = 4.0) -> dict:
    deadline = time.monotonic() + timeout_s
    ov = {}
    while time.monotonic() < deadline:
        ov = client.get("/api/v1/overview").json()
        if ov["processed_total"] >= min_total:
            return ov
        time.sleep(0.08)
    return ov


def test_api_key_lifecycle_scoping_and_auto_service_registration(client):
    # Create a scoped API key restricted to 'billing-api'
    created = client.post(
        "/api/v1/keys",
        json={
            "name": "billing-key",
            "app_name": "ecommerce-suite",
            "scopes": ["ingest"],
            "allowed_services": ["billing-api"],
        },
    )
    assert created.status_code == 201
    key_data = created.json()
    raw_key = key_data["api_key"]
    assert raw_key.startswith("po_live_")

    # Plaintext key is never returned on subsequent GET
    listed = client.get("/api/v1/keys").json()
    assert "api_key" not in listed[0]
    assert listed[0]["key_prefix"].startswith("po_live_")

    # Authorized service succeeds
    ok = client.post(
        "/api/v1/ingest",
        headers={"X-API-Key": raw_key},
        json={
            "service": "billing-api",
            "endpoint": "/charge",
            "status_code": 200,
            "latency_ms": 45.2,
            "level": "INFO",
            "message": "charged ok",
        },
    )
    assert ok.status_code == 202

    # Unauthorized service is rejected with 403
    denied = client.post(
        "/api/v1/ingest",
        headers={"X-API-Key": raw_key},
        json={
            "service": "secret-admin-svc",
            "endpoint": "/dump",
            "status_code": 200,
            "latency_ms": 10.0,
        },
    )
    assert denied.status_code == 403

    _wait_processed(client, 1)

    # Service was auto-registered with app attribution
    svcs = client.get("/api/v1/services").json()
    billing = next(s for s in svcs if s["name"] == "billing-api")
    assert billing["app_name"] == "ecommerce-suite"
    assert billing["event_count"] == 1
    assert billing["status"] == "online"

    # Per-service filtering on overview
    ov_filtered = client.get("/api/v1/overview?service=billing-api").json()
    assert ov_filtered["service_filter"] == "billing-api"
    assert ov_filtered["total_events"] == 1

    # Rotate invalidates old key and issues a new working key
    rotated = client.post(f"/api/v1/keys/{key_data['id']}/rotate").json()
    assert rotated["api_key"] != raw_key
    old_attempt = client.post(
        "/api/v1/ingest",
        headers={"X-API-Key": raw_key},
        json={"service": "billing-api", "endpoint": "/x", "status_code": 200, "latency_ms": 5.0},
    )
    assert old_attempt.status_code == 401

    # Revoke new key
    client.delete(f"/api/v1/keys/{rotated['id']}")
    revoked_attempt = client.post(
        "/api/v1/ingest",
        headers={"X-API-Key": rotated["api_key"]},
        json={"service": "billing-api", "endpoint": "/x", "status_code": 200, "latency_ms": 5.0},
    )
    assert revoked_attempt.status_code == 401


def test_data_retention_policy_and_pruning(client):
    # Insert 2 expired logs (45 days old) and 1 fresh log directly
    now = datetime.now(timezone.utc)
    with session_scope() as db:
        db.add(
            LogEvent(
                timestamp=now - timedelta(days=45),
                service="legacy-svc",
                endpoint="/old",
                status_code=200,
                latency_ms=20.0,
                level="INFO",
            )
        )
        db.add(
            LogEvent(
                timestamp=now - timedelta(days=40),
                service="legacy-svc",
                endpoint="/old2",
                status_code=200,
                latency_ms=25.0,
                level="INFO",
            )
        )
        db.add(
            LogEvent(
                timestamp=now,
                service="fresh-svc",
                endpoint="/new",
                status_code=200,
                latency_ms=15.0,
                level="INFO",
            )
        )

    pol = client.put(
        "/api/v1/admin/retention",
        json={
            "retention_days": 30,
            "max_events": 1000,
            "cleanup_interval_minutes": 10,
            "prune_resolved_incidents_days": 60,
        },
    )
    assert pol.status_code == 200

    res = client.post("/api/v1/admin/retention/prune").json()
    assert res["deleted_logs"] == 2
    assert res["remaining_logs"] == 1


def test_deployment_security_rbac_and_webhook_ssrf_guard(tmp_path: Path):
    sec_settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'sec.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        auth_enabled=True,
        require_ingest_api_key=True,
        admin_username="root",
        admin_password="SuperStrongPassword123!",
        session_secret="test-session-secret-key",
        webhook_require_https=True,
        webhook_allow_private_ips=False,
    )
    app = create_app(settings_override=sec_settings)
    with TestClient(app) as tc:
        # Security headers present
        home = tc.get("/")
        assert home.headers["X-Content-Type-Options"] == "nosniff"
        assert home.headers["X-Frame-Options"] == "DENY"
        assert tc.get("/favicon.ico").status_code == 200

        # Unauthenticated read/ingest rejected
        assert tc.get("/api/v1/overview").status_code == 401
        assert (
            tc.post(
                "/api/v1/ingest",
                json={"service": "s", "endpoint": "/", "status_code": 200, "latency_ms": 1.0},
            ).status_code
            == 401
        )

        # Login as admin
        login = tc.post(
            "/api/v1/auth/login",
            json={"username": "root", "password": "SuperStrongPassword123!"},
        )
        assert login.status_code == 200
        admin_hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
        assert tc.get("/api/v1/overview", headers=admin_hdr).status_code == 200

        # Create viewer account and verify RBAC forbids admin actions
        tc.post(
            "/api/v1/admin/users",
            headers=admin_hdr,
            json={"username": "alice", "password": "ViewerPassword123!", "role": "viewer"},
        )
        v_login = tc.post(
            "/api/v1/auth/login",
            json={"username": "alice", "password": "ViewerPassword123!"},
        ).json()
        viewer_hdr = {"Authorization": f"Bearer {v_login['access_token']}"}
        assert tc.get("/api/v1/overview", headers=viewer_hdr).status_code == 200
        assert tc.get("/api/v1/keys", headers=viewer_hdr).status_code == 403
        assert tc.post("/api/v1/admin/retention/prune", headers=viewer_hdr).status_code == 403

        # SSRF guard blocks HTTP and loopback/metadata webhook URLs
        bad_http = tc.post(
            "/api/v1/admin/webhooks",
            headers=admin_hdr,
            json={"name": "h1", "url": "http://example.com/hook", "channel": "generic"},
        )
        assert bad_http.status_code == 400
        bad_ip = tc.post(
            "/api/v1/admin/webhooks",
            headers=admin_hdr,
            json={"name": "h2", "url": "https://169.254.169.254/latest/meta-data", "channel": "generic"},
        )
        assert bad_ip.status_code == 400

        # Audit log captured security actions
        audit = tc.get("/api/v1/admin/audit", headers=admin_hdr).json()
        assert any(a["action"] == "user.create" for a in audit)


def test_webhook_ssrf_and_hmac_signature_helpers():
    with pytest.raises(ValueError):
        validate_webhook_url("http://127.0.0.1:8000/internal", allow_private_ips=False)
    sig = sign_webhook_payload("whsec_test", b'{"ok":true}', "1700000000")
    assert sig.startswith("t=1700000000,v1=") and len(sig) > 30


def test_python_sdk_batches_registers_and_captures_exceptions(client):
    captured_calls = []

    sdk = PulseOpsClient(
        endpoint="http://testserver",
        service="sdk-checkout-svc",
        app_name="storefront",
        environment="staging",
        version="2.0.1",
        auto_register=False,
        batch_size=10,
        flush_interval_s=60.0,
    )
    try:
        # Route SDK transport through FastAPI TestClient
        def _fake_post(path, payload):
            captured_calls.append(path)
            r = client.post(path, json=payload)
            return 200 <= r.status_code < 300

        sdk._post_json = _fake_post
        assert sdk.register() is True

        @sdk.trace("/checkout/pay", method="POST")
        def pay(fail: bool = False):
            if fail:
                raise RuntimeError("Card processor timeout")
            return "ok"

        assert pay(False) == "ok"
        with pytest.raises(RuntimeError):
            pay(True)
        sdk.flush()
    finally:
        sdk.close()

    assert "/api/v1/services/register" in captured_calls
    assert "/api/v1/ingest/batch" in captured_calls
    _wait_processed(client, 2)
    svcs = client.get("/api/v1/services").json()
    svc = next(s for s in svcs if s["name"] == "sdk-checkout-svc")
    assert svc["sdk_version"] == "1.0.0"
    assert svc["version"] == "2.0.1"
    assert svc["event_count"] == 2
    assert svc["error_count"] == 1
