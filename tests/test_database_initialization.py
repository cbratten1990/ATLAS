"""
Regression tests for ATLAS database initialization and lifecycle.

Verify that database initialization creates required tables,
preserves existing records, and supports repeated execution.

Validate that the FastAPI application initializes its database
during startup, releases database resources during shutdown,
and prevents successful startup when initialization fails.

All database operations use isolated temporary SQLite databases.
"""

from collections.abc import Generator
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from atlas.api.main import app
from atlas.database import (
    AssetRecord,
    VulnerabilityRecord,
    initialize_database,
)

# =============================================================================
# TEST FIXTURES
# =============================================================================


# Provide an isolated database engine without initialized tables.
@pytest.fixture
def uninitialized_engine(
    tmp_path: Path,
) -> Generator[Engine, None, None]:
    """
    Provide a temporary SQLite engine for initialization testing.

    Create an engine without establishing database tables, allowing
    tests to reproduce the state of a fresh ATLAS installation.

    Args:
        tmp_path: Temporary directory provided by pytest.

    Yields:
        An isolated, uninitialized SQLAlchemy engine.
    """
    database_path: Path = tmp_path / "initialization.db"
    test_engine: Engine = create_engine(
        f"sqlite:///{database_path}",
        echo=False,
    )

    try:
        yield test_engine
    finally:
        test_engine.dispose()


# =============================================================================
# DATABASE INITIALIZATION TESTS
# =============================================================================


# Verify that initialization creates every required database table.
def test_initialize_database_creates_required_tables(
    uninitialized_engine: Engine,
) -> None:
    """
    Verify that initialization creates the complete ATLAS schema.

    Confirm that a database without existing tables receives the
    asset, vulnerability, and association tables.
    """
    assert inspect(uninitialized_engine).get_table_names() == []

    initialize_database(uninitialized_engine)

    table_names: set[str] = set(inspect(uninitialized_engine).get_table_names())

    assert table_names == {
        "assets",
        "vulnerabilities",
        "asset_vulnerabilities",
    }


# Verify that repeated initialization does not recreate existing tables.
def test_initialize_database_is_idempotent(
    uninitialized_engine: Engine,
) -> None:
    """
    Verify that database initialization can be executed repeatedly.

    Confirm that subsequent initialization operations complete
    successfully without introducing additional database tables.
    """
    initialize_database(uninitialized_engine)

    original_tables: set[str] = set(inspect(uninitialized_engine).get_table_names())

    initialize_database(uninitialized_engine)
    initialize_database(uninitialized_engine)

    current_tables: set[str] = set(inspect(uninitialized_engine).get_table_names())

    assert current_tables == original_tables
    assert len(current_tables) == 3


# Verify that initialization preserves existing records and associations.
def test_initialize_database_preserves_existing_data(
    uninitialized_engine: Engine,
) -> None:
    """
    Verify that repeated initialization does not remove existing data.

    Create an asset, a vulnerability, and an association before
    reinitializing the database. Confirm that all stored information
    remains available afterward.
    """
    initialize_database(uninitialized_engine)

    with Session(uninitialized_engine) as session:
        asset: AssetRecord = AssetRecord(
            hostname="INIT-TEST-SERVER",
            ip_address="192.0.2.10",
            criticality="HIGH",
        )

        vulnerability: VulnerabilityRecord = VulnerabilityRecord(
            cve_id="CVE-2026-90001",
            description="Synthetic initialization test vulnerability.",
            severity="CRITICAL",
        )

        asset.vulnerabilities.append(vulnerability)

        session.add(asset)
        session.commit()

    initialize_database(uninitialized_engine)

    with Session(uninitialized_engine) as session:
        retrieved_asset: AssetRecord | None = session.get(
            AssetRecord,
            "INIT-TEST-SERVER",
        )

        retrieved_vulnerability: VulnerabilityRecord | None = session.get(
            VulnerabilityRecord,
            "CVE-2026-90001",
        )

        assert retrieved_asset is not None
        assert retrieved_vulnerability is not None

        assert retrieved_asset.ip_address == "192.0.2.10"
        assert retrieved_asset.criticality == "HIGH"

        assert retrieved_vulnerability.severity == "CRITICAL"
        assert retrieved_vulnerability.description == (
            "Synthetic initialization test vulnerability."
        )

        assert len(retrieved_asset.vulnerabilities) == 1
        assert (
            retrieved_asset.vulnerabilities[0].cve_id == retrieved_vulnerability.cve_id
        )


# =============================================================================
# APPLICATION LIFECYCLE TESTS
# =============================================================================


# Verify that application startup initializes a fresh database.
def test_application_startup_initializes_database(
    uninitialized_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that the FastAPI lifespan initializes required tables.

    Redirect the application lifecycle and request dependencies to
    an isolated database and confirm that inventory endpoints are
    operational immediately after application startup.
    """
    monkeypatch.setattr(
        "atlas.api.main.engine",
        uninitialized_engine,
    )

    monkeypatch.setattr(
        "atlas.api.dependencies.engine",
        uninitialized_engine,
    )

    assert inspect(uninitialized_engine).get_table_names() == []

    with TestClient(app) as client:
        table_names: set[str] = set(inspect(uninitialized_engine).get_table_names())

        assert table_names == {
            "assets",
            "vulnerabilities",
            "asset_vulnerabilities",
        }

        assert client.get("/health").status_code == 200

        assets_response = client.get("/assets")
        vulnerabilities_response = client.get("/vulnerabilities")

        assert assets_response.status_code == 200
        assert assets_response.json() == []

        assert vulnerabilities_response.status_code == 200
        assert vulnerabilities_response.json() == []


# Verify that application shutdown releases database engine resources.
def test_application_shutdown_disposes_engine(
    uninitialized_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that the application disposes its engine during shutdown.

    Monitor the isolated engine's disposal method while preserving
    its actual behavior.
    """
    monkeypatch.setattr(
        "atlas.api.main.engine",
        uninitialized_engine,
    )

    dispose_mock: Mock = Mock(
        wraps=uninitialized_engine.dispose,
    )

    monkeypatch.setattr(
        uninitialized_engine,
        "dispose",
        dispose_mock,
    )

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        dispose_mock.assert_not_called()

    dispose_mock.assert_called_once_with()


# Verify that initialization failures prevent application startup.
def test_application_startup_failure_disposes_engine(
    uninitialized_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that database initialization failures abort startup.

    Simulate a database initialization error and confirm that the
    exception propagates while database engine resources are released.
    """
    monkeypatch.setattr(
        "atlas.api.main.engine",
        uninitialized_engine,
    )

    initialization_error: OperationalError = OperationalError(
        "CREATE TABLE",
        None,
        RuntimeError("Simulated database initialization failure."),
    )

    initialization_mock: Mock = Mock(
        side_effect=initialization_error,
    )

    dispose_mock: Mock = Mock(
        wraps=uninitialized_engine.dispose,
    )

    monkeypatch.setattr(
        "atlas.api.main.initialize_database",
        initialization_mock,
    )

    monkeypatch.setattr(
        uninitialized_engine,
        "dispose",
        dispose_mock,
    )

    with pytest.raises(OperationalError):
        with TestClient(app):
            pytest.fail("Application startup should not have succeeded.")

    initialization_mock.assert_called_once_with(
        uninitialized_engine,
    )

    dispose_mock.assert_called_once_with()
