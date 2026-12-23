"""Shared pytest fixtures with isolated temporary SQLite DB and disabled background simulator."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "pulseops_test.db"
    return Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        redis_url="",
        enable_simulator=False,
        seed_historical_events=False,
        worker_flush_interval_ms=80,
        worker_batch_size=50,
        alert_webhook_url="",
        openai_api_key="",
        enable_isolation_forest=True,
    )


@pytest.fixture()
def client(test_settings: Settings):
    app = create_app(settings_override=test_settings)
    with TestClient(app) as tc:
        yield tc
