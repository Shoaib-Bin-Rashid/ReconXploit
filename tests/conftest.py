"""
Shared pytest fixtures for ReconXploit tests.

Unit tests:     Use in-memory SQLite or mocks — no real DB/tools needed.
Integration:    Use a real PostgreSQL test database.
"""

import os
import uuid
import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime

# ── Point config at test env before any imports ──────────────────────────────
os.environ.setdefault("RECON_DB_NAME", "reconxploit_test")
os.environ.setdefault("RECON_DB_PASSWORD", "postgres")
os.environ.setdefault("RECON_DEBUG", "false")
os.environ.setdefault("RECON_SECRET_KEY", "test-secret-key")

# ── Celery eager mode (no broker needed in tests) ─────────────────────────────
os.environ.setdefault("CELERY_TASK_ALWAYS_EAGER", "1")
os.environ.setdefault("CELERY_TASK_EAGER_PROPAGATES", "1")

# ── Offline guard ─────────────────────────────────────────────────────────────
# The suite must never touch the network, start an external tool or reach a
# real database. A test that forgets to mock one of these fails, even when the
# code under test swallows the exception.
import socket
import subprocess

from sqlalchemy.exc import OperationalError


class OfflineViolation(AssertionError):
    """Raised when a test tries to open a connection or spawn a process."""


@pytest.fixture(autouse=True)
def _offline_guard(monkeypatch):
    violations = []

    def _no_network(*args, **kwargs):
        violations.append(f"network access: {args[-2:]!r}")
        raise OfflineViolation(violations[-1])

    def _no_process(self, args, *a, **kw):
        violations.append(f"process spawn: {args!r}")
        raise OfflineViolation(violations[-1])

    def _no_database(*args, **kwargs):
        # Behaves like an unreachable server, without opening a socket.
        raise OperationalError("connect", {}, Exception("database disabled in tests"))

    monkeypatch.setattr(socket.socket, "connect", _no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", _no_network)
    monkeypatch.setattr(socket, "getaddrinfo", _no_network)
    monkeypatch.setattr(subprocess.Popen, "__init__", _no_process)
    monkeypatch.setattr("backend.models.database.SessionLocal", _no_database)
    monkeypatch.setattr("backend.models.database.engine.connect", _no_database)
    yield
    if violations:
        pytest.fail("test went outside the sandbox: " + "; ".join(violations))


# ── Data directory isolation ──────────────────────────────────────────────────
# Every phase writes text files, snapshots and reports under data/. Point all of
# that at a per-test temporary directory so a test run leaves the checkout clean.

@pytest.fixture(autouse=True)
def _isolated_data_dir(tmp_path_factory, monkeypatch):
    root = tmp_path_factory.mktemp("reconxploit")
    data = root / "data"
    data.mkdir()
    monkeypatch.setattr("backend.core.config.BASE_DIR", root)
    monkeypatch.setattr("backend.utils.file_storage.DATA_DIR", data)
    monkeypatch.setattr("backend.modules.change_detection.SNAPSHOT_DIR", data / "snapshots")
    monkeypatch.chdir(root)
    yield root


@pytest.fixture
def sqlite_db(_offline_guard, monkeypatch):
    """
    Real ORM against in-memory SQLite, wired into backend.models.database so
    routers, the CLI and the phase modules run their actual queries.
    Foreign keys are enforced, as they are on PostgreSQL.
    """
    from sqlalchemy import event
    from sqlalchemy.pool import StaticPool

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _record):
        dbapi_conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    monkeypatch.setattr("backend.models.database.engine", engine)
    monkeypatch.setattr("backend.models.database.SessionLocal", factory)
    yield factory
    engine.dispose()


# ── SQLAlchemy in-memory SQLite for unit tests ───────────────────────────────
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.models.models import Base


@pytest.fixture(scope="session")
def sqlite_engine():
    """In-memory SQLite engine (no PostgreSQL required)."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    engine.dispose()


@pytest.fixture(scope="function")
def sqlite_session(sqlite_engine):
    """Isolated SQLite session per test (rolled back after each test)."""
    connection = sqlite_engine.connect()
    transaction = connection.begin()
    Session = sessionmaker(bind=connection)
    session = Session()

    yield session

    session.close()
    transaction.rollback()
    connection.close()


# ── Sample data factories ────────────────────────────────────────────────────

@pytest.fixture
def sample_target_data():
    return {
        "domain": "example.com",
        "organization": "Example Corp",
        "description": "Test target",
        "status": "active",
    }


@pytest.fixture
def sample_scan_data():
    return {
        "scan_type": "full",
        "status": "pending",
    }


@pytest.fixture
def mock_subprocess_success():
    """Mock subprocess.run returning successful output."""
    with patch("subprocess.run") as mock_run:
        result = MagicMock()
        result.returncode = 0
        result.stdout = "sub1.example.com\nsub2.example.com\nsub3.example.com\n"
        result.stderr = ""
        mock_run.return_value = result
        yield mock_run


@pytest.fixture
def mock_subprocess_failure():
    """Mock subprocess.run simulating tool not found."""
    with patch("subprocess.run") as mock_run:
        mock_run.side_effect = FileNotFoundError("tool not found")
        yield mock_run


@pytest.fixture
def mock_db_session():
    """Simple mock DB session for unit tests."""
    session = MagicMock()
    session.query.return_value.filter.return_value.first.return_value = None
    session.query.return_value.filter.return_value.all.return_value = []
    session.query.return_value.filter.return_value.count.return_value = 0
    return session
