"""SQLAlchemy 2.0 engine, session management, WAL config, and lightweight schema upgrades."""

from collections.abc import Generator
from contextlib import contextmanager

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def _build_engine(database_url: str) -> Engine:
    connect_args: dict = {}
    kwargs: dict = {"future": True, "pool_pre_ping": True}

    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        kwargs["connect_args"] = connect_args
    else:
        kwargs["pool_size"] = 10
        kwargs["max_overflow"] = 20

    eng = create_engine(database_url, **kwargs)

    if database_url.startswith("sqlite"):

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.close()

    return eng


_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def configure_database(database_url: str | None = None) -> Engine:
    """Configure or reconfigure the global database engine (used by tests too)."""
    global _engine, _SessionLocal
    url = database_url or get_settings().database_url
    if _engine is not None:
        _engine.dispose()
    _engine = _build_engine(url)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False, future=True)
    return _engine


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        configure_database()
    assert _engine is not None
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    global _SessionLocal
    if _SessionLocal is None:
        configure_database()
    assert _SessionLocal is not None
    return _SessionLocal


def _ensure_sqlite_columns(eng: Engine) -> None:
    """Safely add newly introduced columns to existing local SQLite databases."""
    if not eng.url.drivername.startswith("sqlite"):
        return
    inspector = inspect(eng)
    tables = set(inspector.get_table_names())
    with eng.begin() as conn:
        if "log_events" in tables:
            existing = {c["name"] for c in inspector.get_columns("log_events")}
            for col_name, col_ddl in [
                ("app_name", "VARCHAR(80) DEFAULT ''"),
                ("environment", "VARCHAR(32) DEFAULT 'default'"),
                ("api_key_id", "INTEGER"),
            ]:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE log_events ADD COLUMN {col_name} {col_ddl}"))
        if "users" in tables:
            user_cols = {c["name"] for c in inspector.get_columns("users")}
            if "allowed_apps_json" not in user_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN allowed_apps_json TEXT DEFAULT '[]'"))


def init_db() -> None:
    """Create database tables if they do not exist and apply safe column upgrades."""
    from app import models  # noqa: F401

    eng = get_engine()
    Base.metadata.create_all(bind=eng)
    _ensure_sqlite_columns(eng)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped DB session."""
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    """Context manager for background worker/simulator DB operations."""
    db = get_session_factory()()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
