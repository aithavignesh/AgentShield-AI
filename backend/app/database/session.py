"""Database engine, session factory, PostgreSQL RLS bindings, and FastAPI dependency."""

from typing import Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.database.tenant_rls import bind_session_rls_listeners, register_pg_rls_listeners


def _build_engine():
    settings = get_settings()
    connect_args = {}
    if settings.is_sqlite:
        connect_args = {"check_same_thread": False}

    engine = create_engine(
        settings.normalized_database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )

    if settings.is_sqlite:
        @event.listens_for(engine, "connect")
        def _enable_sqlite_fks(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    else:
        register_pg_rls_listeners(engine)

    return engine


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
bind_session_rls_listeners(SessionLocal)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session with fail-closed RLS defaults and ensure closure."""
    db = SessionLocal()
    db.info["rls_org_id"] = None
    db.info["rls_bypass"] = False
    try:
        yield db
    finally:
        db.close()
