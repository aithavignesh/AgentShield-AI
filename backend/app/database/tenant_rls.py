"""Transaction-scoped PostgreSQL Row-Level Security (RLS) tenant context & lifecycle helpers."""

from contextlib import contextmanager
from typing import Iterator, Optional

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.orm import Session


RLS_ORG_GUC = "app.current_org_id"
RLS_BYPASS_GUC = "app.bypass_rls"


def _apply_gucs_to_connection(
    connection: Connection,
    *,
    org_id: Optional[str],
    bypass: bool,
) -> None:
    if connection.dialect.name != "postgresql":
        return
    connection.execute(
        text(
            "SELECT set_config('app.current_org_id', :org_id, true), "
            "set_config('app.bypass_rls', :bypass, true)"
        ),
        {
            "org_id": (org_id or "").strip(),
            "bypass": "true" if bypass else "false",
        },
    )


def register_pg_rls_listeners(engine: Engine) -> None:
    """Attach pool-safety listeners ensuring PostgreSQL GUCs never leak across pooled checkouts."""
    from sqlalchemy import event

    if engine.dialect.name != "postgresql":
        return

    @event.listens_for(engine, "checkout")
    def _reset_rls_on_checkout(dbapi_connection, _connection_record, _connection_proxy):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute(
                "SELECT set_config('app.current_org_id', '', false), "
                "set_config('app.bypass_rls', 'false', false)"
            )
            dbapi_connection.commit()
        finally:
            cursor.close()


def bind_session_rls_listeners(session_factory) -> None:
    """Re-apply session's active transaction-local RLS context whenever a new DB transaction begins."""
    from sqlalchemy import event

    @event.listens_for(session_factory, "after_begin")
    def _apply_rls_after_begin(session: Session, _transaction, connection: Connection):
        if connection.dialect.name != "postgresql":
            return
        org_id = session.info.get("rls_org_id")
        bypass = bool(session.info.get("rls_bypass", False))
        _apply_gucs_to_connection(connection, org_id=org_id, bypass=bypass)


def set_session_tenant_context(
    db: Session,
    organization_id: Optional[str],
    *,
    bypass: bool = False,
) -> None:
    """Bind tenant organization_id (or explicit system bypass) to the session's transaction context."""
    clean_org = (organization_id or "").strip() or None
    db.info["rls_org_id"] = clean_org
    db.info["rls_bypass"] = bool(bypass)
    if (
        db.bind is not None
        and db.bind.dialect.name == "postgresql"
        and getattr(db, "is_active", True)
        and db.in_transaction()
    ):
        conn = db.connection()
        _apply_gucs_to_connection(conn, org_id=clean_org, bypass=bool(bypass))


def clear_session_tenant_context(db: Session) -> None:
    """Reset session RLS context back to fail-closed (no tenant, no bypass)."""
    set_session_tenant_context(db, None, bypass=False)


@contextmanager
def system_rls_context(db: Session, *, reason: str = "system") -> Iterator[Session]:
    """Temporarily grant explicit transaction-scoped RLS bypass for authorized system/auth lookups."""
    prev_org = db.info.get("rls_org_id")
    prev_bypass = bool(db.info.get("rls_bypass", False))
    db.info["rls_reason"] = reason
    set_session_tenant_context(db, prev_org, bypass=True)
    try:
        yield db
    finally:
        set_session_tenant_context(db, prev_org, bypass=prev_bypass)
        db.info.pop("rls_reason", None)
