"""Tests for the 3 closed production gaps: Fernet secret encryption, app-level rate limit, Alembic."""

from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient

from app.config import Settings
from app.database import session_scope
from app.main import create_app
from app.models import WebhookConfig
from app.security import decrypt_secret, encrypt_secret


def test_webhook_secret_encrypted_at_rest_with_fernet(tmp_path: Path):
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 'enc.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        encryption_key="test-master-fernet-passphrase-2026",
        webhook_allow_private_ips=False,
        webhook_require_https=True,
    )
    token = encrypt_secret("whsec_super_secret_value", cfg)
    assert token.startswith("enc:")
    assert "whsec_super_secret_value" not in token
    assert decrypt_secret(token, cfg) == "whsec_super_secret_value"

    # Legacy plaintext passes through safely
    assert decrypt_secret("legacy_plain_secret", cfg) == "legacy_plain_secret"

    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        r = tc.post(
            "/api/v1/admin/webhooks",
            json={
                "name": "secure-slack",
                "channel": "slack",
                "url": "https://hooks.slack.com/services/T00/B00/XXX",
                "signing_secret": "whsec_live_hmac_key",
                "min_severity": "high",
            },
        )
        assert r.status_code == 201
        assert r.json()["has_secret"] is True
        assert "signing_secret" not in r.json()

        with session_scope() as db:
            row = db.query(WebhookConfig).filter_by(name="secure-slack").one()
            assert row.signing_secret.startswith("enc:")
            assert "whsec_live_hmac_key" not in row.signing_secret
            assert decrypt_secret(row.signing_secret, cfg) == "whsec_live_hmac_key"


def test_shared_app_level_rate_limiting_across_multiple_keys(tmp_path: Path):
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 'rl.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        ingest_rate_limit_per_min=3,
        require_ingest_api_key=True,
        auth_enabled=True,
        admin_username="admin",
        admin_password="StrongPassword123!",
        session_secret="rl-secret",
    )
    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "StrongPassword123!"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        key1 = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={"name": "k1", "app_name": "shared-app", "scopes": ["ingest"]},
        ).json()["api_key"]
        key2 = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={"name": "k2", "app_name": "shared-app", "scopes": ["ingest"]},
        ).json()["api_key"]
        other_app_key = tc.post(
            "/api/v1/keys",
            headers=hdr,
            json={"name": "k3", "app_name": "other-app", "scopes": ["ingest"]},
        ).json()["api_key"]

        ev = {"service": "svc", "endpoint": "/x", "status_code": 200, "latency_ms": 10.0}
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": key1}, json=ev).status_code == 202
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": key1}, json=ev).status_code == 202
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": key2}, json=ev).status_code == 202
        # 4th request across same app_name ('shared-app') using key2 is rate-limited!
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": key2}, json=ev).status_code == 429
        # Different application ('other-app') still has its own independent quota!
        assert tc.post("/api/v1/ingest", headers={"X-API-Key": other_app_key}, json=ev).status_code == 202


def test_alembic_upgrade_and_downgrade_cycle(tmp_path: Path):
    db_url = f"sqlite:///{(tmp_path / 'mig.db').as_posix()}"
    root = Path(__file__).resolve().parent.parent
    for cmd in ("upgrade head", "downgrade base", "upgrade head"):
        proc = subprocess.run(
            [sys.executable, "-m", "alembic", "-x", f"db_url={db_url}", *cmd.split()],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"alembic {cmd} failed: {proc.stderr}"
