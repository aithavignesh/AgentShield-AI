"""Pytest fixtures providing an isolated in-memory/temp SQLite DB and FastAPI TestClient."""

import os
from pathlib import Path
import sys
import tempfile

_PYTEST_BOOT_DB = Path(tempfile.gettempdir()) / f"agentshield_pytest_boot_{os.getpid()}.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_PYTEST_BOOT_DB.as_posix()}"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.database.seed import seed_all
from app.database.session import get_db
from app.main import app
from app.models import Base


@pytest.fixture(scope="function")
def db_session(tmp_path):
    db_file = tmp_path / "test_agentshield.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=engine, future=True
    )
    session = TestingSessionLocal()
    seed_all(session)
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture(scope="function")
def client(db_session):
    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
