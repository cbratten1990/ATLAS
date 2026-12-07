"""
Shared pytest fixtures for the ATLAS cybersecurity application.

This module provides reusable test fixtures that support automated
testing across multiple ATLAS test modules.

Fixtures defined here create isolated testing environments, manage
database sessions, and ensure tests do not interfere with one another.

Fixtures:
    db_session: Provides an isolated SQLite database session for
        testing database models and repository operations.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from atlas.api.dependencies import get_db_session
from atlas.api.main import app
from atlas.database import Base

# =============================================================================
# DATABASE TEST FIXTURES
# =============================================================================


@pytest.fixture(scope="function")
def db_session(tmp_path):
    """
    Provide an isolated SQLite database session for ATLAS tests.

    Creates a temporary SQLite database and initializes its tables
    before yielding an active SQLAlchemy session to the test.

    After the test completes, the session is closed and the database
    engine is disposed of to release resources.
    """
    # Set up the temporary database and initialize its tables.
    database_path = tmp_path / "test.db"
    test_engine = create_engine(f"sqlite:///{database_path}", echo=False)

    # Enable SQLite foreign-key enforcement for each test database connection.
    @event.listens_for(test_engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:
        """
        Enable SQLite foreign-key constraint enforcement.

        Execute the foreign_keys PRAGMA whenever SQLAlchemy establishes
        a new DBAPI connection to the isolated test database.
        """
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(test_engine)

    try:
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
def api_client(db_session: Session):
    """
    Provide a FastAPI TestClient backed by the pytest database session.

    Override the application's database dependency so that API requests
    use the isolated test database instead of the development database.

    Yield the configured client for each test and remove the dependency
    override afterward to prevent configuration leakage between tests.
    """

    # Supply the existing pytest database session to API endpoints.
    def override_get_db_session():
        """
        Yield the isolated SQLAlchemy session to FastAPI endpoints.

        Reuse the pytest-managed database session so API operations
        and test assertions access the same database records.
        """
        yield db_session

    app.dependency_overrides[get_db_session] = override_get_db_session

    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db_session, None)
