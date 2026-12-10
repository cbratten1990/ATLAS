"""
Shared pytest fixtures for the ATLAS cybersecurity application.

This module provides reusable test fixtures that support automated
testing across multiple ATLAS test modules.

Fixtures defined here create isolated testing environments, manage
database sessions, and ensure tests do not interfere with one another.

Fixtures:
    db_session: Provides an isolated SQLite database session for
        testing database models and repository operations.
    api_client: Provides a FastAPI test client configured to use
        the isolated test database session.
"""

from collections.abc import Generator
from pathlib import Path
from sqlite3 import Connection, Cursor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import ConnectionPoolEntry

from atlas.api.dependencies import get_db_session
from atlas.api.main import app
from atlas.database import initialize_database

# =============================================================================
# DATABASE TEST FIXTURES
# =============================================================================


# Provide an isolated SQLite database session for each automated test.
@pytest.fixture(scope="function")
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    """
    Provide an isolated SQLite database session for ATLAS tests.

    Creates a temporary SQLite database and initializes its tables
    before yielding an active SQLAlchemy session to the test.

    After the test completes, the session is closed and the database
    engine is disposed of to release resources.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Yields:
        An isolated SQLAlchemy database session.
    """
    # Set up the temporary database and initialize its tables.
    database_path: Path = tmp_path / "test.db"
    test_engine: Engine = create_engine(
        f"sqlite:///{database_path}",
        echo=False,
    )

    # Enable SQLite foreign-key enforcement for each database connection.
    @event.listens_for(test_engine, "connect")
    def enable_sqlite_foreign_keys(
        dbapi_connection: Connection,
        connection_record: ConnectionPoolEntry,
    ) -> None:
        """
        Enable SQLite foreign-key constraint enforcement.

        Execute the foreign_keys PRAGMA whenever SQLAlchemy establishes
        a new DBAPI connection to the isolated test database.

        Args:
            dbapi_connection: Active SQLite database connection.
            connection_record: SQLAlchemy connection pool entry.
        """
        cursor: Cursor = dbapi_connection.cursor()

        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

    try:
        initialize_database(test_engine)

        with Session(test_engine) as session:
            yield session
    finally:
        # Release database resources after the test completes.
        test_engine.dispose()


# =============================================================================
# API TEST FIXTURES
# =============================================================================


# Provide a FastAPI test client connected to an isolated database session.
@pytest.fixture
def api_client(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[TestClient, None, None]:
    """
    Provide a FastAPI TestClient backed by the pytest database session.

    Override the application's database dependency and lifecycle
    engine so that API requests and startup operations use the
    isolated test database instead of the development database.

    Yield the configured client for each test and remove the dependency
    override afterward to prevent configuration leakage between tests.

    Args:
        db_session: Isolated SQLAlchemy database session.
        monkeypatch: Pytest fixture used to temporarily replace
            the application lifecycle database engine.

    Yields:
        A configured FastAPI test client.
    """
    # Retrieve the isolated database engine from the pytest session.
    test_engine = db_session.get_bind()

    assert isinstance(test_engine, Engine)

    # Redirect application lifecycle operations to the test database.
    monkeypatch.setattr("atlas.api.main.engine", test_engine)

    # Supply the existing pytest database session to API endpoints.
    def override_get_db_session() -> Generator[Session, None, None]:
        """
        Yield the isolated SQLAlchemy session to FastAPI endpoints.

        Reuse the pytest-managed database session so API operations
        and test assertions access the same database records.

        Yields:
            The existing pytest-managed SQLAlchemy session.
        """
        yield db_session

    app.dependency_overrides[get_db_session] = override_get_db_session

    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db_session, None)
