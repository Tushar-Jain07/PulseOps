"""Tests for #3 (mid-runtime Redis failover/recovery) and #5 (MultiFernet rotation + tenant isolation)."""

import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.database import session_scope
from app.main import create_app
from app.models import WebhookConfig
from app.queue import AsyncMemoryQueue, ResilientIngestionQueue
from app.security import decrypt_secret, encrypt_secret


class _FlakyRedisQueue:
    """Fake Redis queue that can be toggled offline mid-runtime."""

    backend_name = "redis"

    def __init__(self) -> None:
        self.online = True
        self.items: list[dict] = []

    async def ping(self) -> bool:
        return self.online

    async def enqueue_many(self, events: list[dict]) -> int:
        if not self.online:
            raise ConnectionError("Redis connection lost")
        self.items.extend(events)
        return len(self.items)

    async def dequeue_batch(self, max_items: int, timeout_s: float) -> list[dict]:
        if not self.online:
            raise ConnectionError("Redis connection lost")
        out = self.items[:max_items]
        self.items = self.items[max_items:]
        return out

    async def depth(self) -> int:
        if not self.online:
            raise ConnectionError("Redis connection lost")
        return len(self.items)


async def test_mid_runtime_redis_failover_and_auto_recovery():
    primary = _FlakyRedisQueue()
    fallback = AsyncMemoryQueue(max_size=100)
    q = ResilientIngestionQueue(primary=primary, fallback=fallback, reconnect_interval_s=0.0)  # type: ignore[arg-type]

    # 1. Normal Redis mode
    assert q.backend_name == "redis"
    await q.enqueue_many([{"id": 1}])
    assert len(primary.items) == 1

    # 2. Redis dies mid-runtime -> seamlessly buffers into memory
    primary.online = False
    await q.enqueue_many([{"id": 2}, {"id": 3}])
    assert q.backend_name == "redis-degraded(memory)"
    assert q.failover_events == 1
    assert await q.depth() == 2

    # 3. Redis comes back -> auto-recovers and replays buffered items back into Redis
    primary.online = True
    await q.enqueue_many([{"id": 4}])
    assert q.backend_name == "redis"
    assert q.recoveries == 1
    assert [x["id"] for x in primary.items] == [1, 2, 3, 4]


def test_multifernet_zero_downtime_key_rotation(tmp_path: Path):
    db_url = f"sqlite:///{(tmp_path / 'mf.db').as_posix()}"
    old_cfg = Settings(
        database_url=db_url,
        enable_simulator=False,
        seed_historical_events=False,
        encryption_key="old-key-2025",
    )
    old_encrypted = encrypt_secret("whsec_rotate_me", old_cfg)

    # Boot with NEW primary key first, OLD key second (MultiFernet rotation window)
    rotate_cfg = Settings(
        database_url=db_url,
        enable_simulator=False,
        seed_historical_events=False,
        encryption_key="new-key-2026,old-key-2025",
        webhook_require_https=True,
    )
    app = create_app(settings_override=rotate_cfg)
    with TestClient(app) as tc:
        with session_scope() as db:
            db.add(
                WebhookConfig(
                    name="legacy-hook",
                    url="https://hooks.slack.com/services/T00/B00/XYZ",
                    channel="slack",
                    signing_secret=old_encrypted,
                    min_severity="high",
                    is_active=True,
                )
            )

        # Still decryptable during rotation window
        assert decrypt_secret(old_encrypted, rotate_cfg) == "whsec_rotate_me"

        # Trigger live re-encryption under new primary key
        rot = tc.post("/api/v1/admin/security/rotate-secrets")
        assert rot.status_code == 200
        assert rot.json()["rotated_count"] == 1
        assert rot.json()["active_key_slots"] == 2

        with session_scope() as db:
            new_stored = db.query(WebhookConfig).filter_by(name="legacy-hook").one().signing_secret

    # Verify old key can now be completely removed and secret STILL decrypts!
    final_cfg = Settings(
        database_url=db_url,
        enable_simulator=False,
        seed_historical_events=False,
        encryption_key="new-key-2026",
    )
    assert new_stored != old_encrypted
    assert decrypt_secret(new_stored, final_cfg) == "whsec_rotate_me"


def test_strict_tenant_isolation_for_viewer_users(tmp_path: Path):
    cfg = Settings(
        database_url=f"sqlite:///{(tmp_path / 'tenant.db').as_posix()}",
        enable_simulator=False,
        seed_historical_events=False,
        auth_enabled=True,
        admin_username="admin",
        admin_password="AdminPassword123!",
        session_secret="tenant-session-secret",
        require_ingest_api_key=True,
        worker_flush_interval_ms=60,
    )
    app = create_app(settings_override=cfg)
    with TestClient(app) as tc:
        admin_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "AdminPassword123!"},
        ).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        key_a = tc.post(
            "/api/v1/keys",
            headers=admin_hdr,
            json={"name": "ka", "app_name": "storefront", "scopes": ["ingest"]},
        ).json()["api_key"]
        key_b = tc.post(
            "/api/v1/keys",
            headers=admin_hdr,
            json={"name": "kb", "app_name": "finance-app", "scopes": ["ingest"]},
        ).json()["api_key"]

        tc.post(
            "/api/v1/ingest",
            headers={"X-API-Key": key_a},
            json={"service": "shop-api", "endpoint": "/buy", "status_code": 500, "latency_ms": 90, "level": "ERROR", "message": "shop boom"},
        )
        tc.post(
            "/api/v1/ingest",
            headers={"X-API-Key": key_b},
            json={"service": "ledger-api", "endpoint": "/pay", "status_code": 500, "latency_ms": 110, "level": "ERROR", "message": "ledger boom"},
        )

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if tc.get("/api/v1/overview", headers=admin_hdr).json()["processed_total"] >= 2:
                break
            time.sleep(0.08)

        # Create tenant-scoped viewer for 'storefront' only
        u = tc.post(
            "/api/v1/admin/users",
            headers=admin_hdr,
            json={"username": "shop_viewer", "password": "ViewerPassword123!", "role": "viewer", "allowed_apps": ["storefront"]},
        )
        assert u.status_code == 201
        assert u.json()["allowed_apps"] == ["storefront"]

        v_tok = tc.post(
            "/api/v1/auth/login",
            json={"username": "shop_viewer", "password": "ViewerPassword123!"},
        ).json()["access_token"]
        v_hdr = {"Authorization": f"Bearer {v_tok}"}

        # Sees ONLY storefront data
        assert [s["name"] for s in tc.get("/api/v1/services", headers=v_hdr).json()] == ["shop-api"]
        ov = tc.get("/api/v1/overview", headers=v_hdr).json()
        assert ov["total_events"] == 1
        assert ov["services_count"] == 1
        assert [i["service"] for i in tc.get("/api/v1/incidents", headers=v_hdr).json()] == ["shop-api"]

        # Direct access to finance-app service/incident is blocked with 403
        assert tc.get("/api/v1/overview?service=ledger-api", headers=v_hdr).status_code == 403
        assert tc.get("/api/v1/incidents?service=ledger-api", headers=v_hdr).status_code == 403
        admin_incs = tc.get("/api/v1/incidents", headers=admin_hdr).json()
        ledger_inc = next(i for i in admin_incs if i["service"] == "ledger-api")
        assert tc.get(f"/api/v1/incidents/{ledger_inc['id']}", headers=v_hdr).status_code == 403
