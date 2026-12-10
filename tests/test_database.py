"""
Unit tests for ATLAS database operations and persistence.

This module verifies that SQLAlchemy ORM models correctly interact
with SQLite databases, including asset insertion, retrieval, and
database constraint enforcement.

Tests use isolated temporary SQLite databases to prevent modifications
to production application data.

Fixtures:
    db_session: Provides an isolated SQLAlchemy database session
        with initialized tables for each test.

Test Coverage:
    - Asset insertion and persistence.
    - Asset retrieval using primary keys.
    - Handling nonexistent database records.
    - Enforcement of unique primary-key constraints.
"""

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from atlas.database import (
    AssetRecord,
    VulnerabilityRecord,
    asset_vulnerabilities,
    engine,
)

# =============================================================================
# ASSET INSERTION TESTS
# =============================================================================


# Verify insert asset.
def test_insert_asset(db_session: Session) -> None:
    """
    Verify that an asset can be inserted into the test database.
    """
    asset: AssetRecord = AssetRecord(
        hostname="TEST-SERVER-01",
        ip_address="10.0.0.10",
        criticality="high",
    )
    db_session.add(asset)
    db_session.commit()
    retrieved_asset: AssetRecord | None = db_session.get(AssetRecord, "TEST-SERVER-01")

    assert retrieved_asset is not None
    assert retrieved_asset.hostname == "TEST-SERVER-01"
    assert retrieved_asset.ip_address == "10.0.0.10"
    assert retrieved_asset.criticality == "high"


# =============================================================================
# ASSET RETRIEVAL TESTS
# =============================================================================


# Verify asset persists across sessions.
def test_asset_persists_across_sessions(db_session: Session) -> None:
    """
    Verify that committed assets remain accessible in a new session.
    """
    asset: AssetRecord = AssetRecord(
        hostname="PERSISTENCE-SERVER-01", ip_address="10.0.0.20", criticality="medium"
    )
    db_session.add(asset)
    db_session.commit()
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as new_session:
        retrieved_asset: AssetRecord | None = new_session.get(
            AssetRecord, "PERSISTENCE-SERVER-01"
        )

        assert retrieved_asset is not None
        assert retrieved_asset.hostname == "PERSISTENCE-SERVER-01"
        assert retrieved_asset.ip_address == "10.0.0.20"
        assert retrieved_asset.criticality == "medium"


# Verify get nonexistent asset.
def test_get_nonexistent_asset(db_session: Session) -> None:
    """
    Verify that retrieving an unknown asset returns None.
    """
    unknown_asset: AssetRecord | None = db_session.get(AssetRecord, "UNKNOWN-SERVER")

    assert unknown_asset is None


# =============================================================================
# DATABASE CONSTRAINT TESTS
# =============================================================================


# Verify duplicate hostname raises integrity error.
def test_duplicate_hostname_raises_integrity_error(db_session: Session) -> None:
    """
    Verify that duplicate asset hostnames violate the primary key constraint.
    """
    asset_1: AssetRecord = AssetRecord(
        hostname="DUPLICATE-SERVER",
        ip_address="10.0.0.10",
        criticality="high",
    )
    db_session.add(asset_1)
    db_session.commit()

    asset_2: AssetRecord = AssetRecord(
        hostname="DUPLICATE-SERVER",
        ip_address="10.0.0.99",
        criticality="low",
    )
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as duplicate_session:
        duplicate_session.add(asset_2)

        with pytest.raises(IntegrityError):
            duplicate_session.commit()

        duplicate_session.rollback()


# Verify duplicate insert preserves original asset.
def test_duplicate_insert_preserves_original_asset(db_session: Session) -> None:
    """
    Verify that a rejected duplicate insert does not modify the original asset.
    """
    asset_1: AssetRecord = AssetRecord(
        hostname="SECURE-SERVER-01",
        ip_address="10.0.0.50",
        criticality="critical",
    )
    db_session.add(asset_1)
    db_session.commit()

    asset_2: AssetRecord = AssetRecord(
        hostname="SECURE-SERVER-01",
        ip_address="10.0.0.99",
        criticality="low",
    )
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as duplicate_session:
        duplicate_session.add(asset_2)

        with pytest.raises(IntegrityError):
            duplicate_session.commit()

        duplicate_session.rollback()

    original_asset: AssetRecord | None = db_session.get(AssetRecord, "SECURE-SERVER-01")

    assert original_asset is not None
    assert original_asset.ip_address == "10.0.0.50"
    assert original_asset.criticality == "critical"


# =============================================================================
# DATABASE UPDATE TESTS
# =============================================================================


# Verify update asset criticality.
def test_update_asset_criticality(db_session: Session) -> None:
    """
    Verify that updating an asset's criticality persists in the database.
    """
    asset: AssetRecord = AssetRecord(
        hostname="UPDATE-SERVER-01",
        ip_address="10.0.0.75",
        criticality="low",
    )
    db_session.add(asset)
    db_session.commit()

    retrieved_asset: AssetRecord | None = db_session.get(
        AssetRecord, "UPDATE-SERVER-01"
    )
    assert retrieved_asset is not None
    retrieved_asset.criticality = "critical"
    db_session.commit()

    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as new_session:
        updated_asset: AssetRecord | None = new_session.get(
            AssetRecord, "UPDATE-SERVER-01"
        )

        assert updated_asset is not None
        assert updated_asset.hostname == "UPDATE-SERVER-01"
        assert updated_asset.ip_address == "10.0.0.75"
        assert updated_asset.criticality == "critical"


# =============================================================================
# DATABASE DELETION TESTS
# =============================================================================


# Verify delete asset.
def test_delete_asset(db_session: Session) -> None:
    """
    Verify that deleting an asset removes it from the database.
    """
    asset: AssetRecord = AssetRecord(
        hostname="DELETE-SERVER-01",
        ip_address="10.0.0.90",
        criticality="medium",
    )
    db_session.add(asset)
    db_session.commit()

    retrieved_asset: AssetRecord | None = db_session.get(
        AssetRecord, "DELETE-SERVER-01"
    )

    assert retrieved_asset is not None

    db_session.delete(retrieved_asset)
    db_session.commit()

    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as new_session:
        deleted_asset: AssetRecord | None = new_session.get(
            AssetRecord, "DELETE-SERVER-01"
        )

        assert deleted_asset is None


# =============================================================================
# VULNERABILITY DATABASE MODEL TESTS
# =============================================================================


# Verify create vulnerability record.
def test_create_vulnerability_record(db_session: Session) -> None:
    """
    Verify that a vulnerability record can be persisted in SQLite.
    """
    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-12345",
        description="Remote code execution vulnerability",
        severity="critical",
    )
    db_session.add(vulnerability)
    db_session.commit()

    retrieved_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord,
        "CVE-2025-12345",
    )

    assert retrieved_vulnerability is not None
    assert retrieved_vulnerability.cve_id == "CVE-2025-12345"
    assert retrieved_vulnerability.description == "Remote code execution vulnerability"
    assert retrieved_vulnerability.severity == "critical"


# Verify duplicate cve raises integrity error.
def test_duplicate_cve_raises_integrity_error(db_session: Session) -> None:
    """
    Verify that duplicate CVE identifiers violate the primary key constraint.
    """
    vulnerability_1: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-99999",
        description="Original vulnerability",
        severity="high",
    )
    db_session.add(vulnerability_1)
    db_session.commit()

    vulnerability_2: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-99999",
        description="Duplicate vulnerability",
        severity="critical",
    )
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as new_session:
        new_session.add(vulnerability_2)

        with pytest.raises(IntegrityError):
            new_session.commit()

        new_session.rollback()


# Verify duplicate cve preserves original vulnerability.
def test_duplicate_cve_preserves_original_vulnerability(db_session: Session) -> None:
    """
    Verify that a rejected duplicate CVE does not modify the original record.
    """
    vulnerability_1: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-88888",
        description="Original security vulnerability",
        severity="medium",
    )
    db_session.add(vulnerability_1)
    db_session.commit()

    vulnerability_2: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-88888",
        description="Tampered vulnerability description",
        severity="critical",
    )
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    # Attempt to insert a duplicate vulnerability.
    with Session(test_engine) as duplicate_session:
        duplicate_session.add(vulnerability_2)

        with pytest.raises(IntegrityError):
            duplicate_session.commit()

        duplicate_session.rollback()

    # Verify the original vulnerability remains unchanged.
    with Session(test_engine) as verification_session:
        original_vulnerability: VulnerabilityRecord | None = verification_session.get(
            VulnerabilityRecord,
            "CVE-2025-88888",
        )

        assert original_vulnerability is not None
        assert original_vulnerability.description == "Original security vulnerability"
        assert original_vulnerability.severity == "medium"


# Verify vulnerability persists across sessions.
def test_vulnerability_persists_across_sessions(db_session: Session) -> None:
    """
    Verify that a committed vulnerability remains accessible
    through an independent database session.
    """
    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-77777",
        description="Privilege escalation vulnerability",
        severity="high",
    )
    db_session.add(vulnerability)
    db_session.commit()
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as new_session:
        retrieved_vulnerability: VulnerabilityRecord | None = new_session.get(
            VulnerabilityRecord, "CVE-2025-77777"
        )

        assert retrieved_vulnerability is not None
        assert retrieved_vulnerability.cve_id == "CVE-2025-77777"
        assert (
            retrieved_vulnerability.description == "Privilege escalation vulnerability"
        )
        assert retrieved_vulnerability.severity == "high"


# Verify get nonexistent vulnerability.
def test_get_nonexistent_vulnerability(db_session: Session) -> None:
    """
    Verify that retrieving an unknown CVE identifier returns None.
    """
    unknown_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord, "CVE-2025-00000"
    )

    assert unknown_vulnerability is None


# Verify update vulnerability severity.
def test_update_vulnerability_severity(db_session: Session) -> None:
    """
    Verify that updating a vulnerability's severity persists
    across independent database sessions.
    """
    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-66666",
        description="Authentication bypass vulnerability",
        severity="medium",
    )
    db_session.add(vulnerability)
    db_session.commit()

    retrieved_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord, "CVE-2025-66666"
    )
    assert retrieved_vulnerability is not None

    retrieved_vulnerability.severity = "critical"
    db_session.commit()
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as verification_session:
        retrieved_vulnerability_2: VulnerabilityRecord | None = (
            verification_session.get(VulnerabilityRecord, "CVE-2025-66666")
        )

        assert retrieved_vulnerability_2 is not None
        assert retrieved_vulnerability_2.cve_id == "CVE-2025-66666"
        assert (
            retrieved_vulnerability_2.description
            == "Authentication bypass vulnerability"
        )
        assert retrieved_vulnerability_2.severity == "critical"


# Verify delete vulnerability.
def test_delete_vulnerability(db_session: Session) -> None:
    """
    Verify that deleting a vulnerability removes it
    from persistent database storage.
    """
    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2025-55555",
        description="Information disclosure vulnerability",
        severity="low",
    )
    db_session.add(vulnerability)
    db_session.commit()

    retrieved_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord, "CVE-2025-55555"
    )
    assert retrieved_vulnerability is not None

    db_session.delete(retrieved_vulnerability)
    db_session.commit()
    test_engine = db_session.get_bind()
    assert isinstance(test_engine, (Engine, Connection))

    with Session(test_engine) as verification_session:
        retrieved_vulnerability_2: VulnerabilityRecord | None = (
            verification_session.get(VulnerabilityRecord, "CVE-2025-55555")
        )
        assert retrieved_vulnerability_2 is None


# =============================================================================
# SQLITE FOREIGN KEY INTEGRITY TESTS
# =============================================================================


# Verify whether SQLite enforces foreign-key constraints in test sessions.
def test_sqlite_foreign_keys_are_enabled(db_session: Session) -> None:
    """
    Verify that SQLite foreign-key enforcement is enabled.

    Query SQLite's foreign_keys PRAGMA setting using the isolated
    test database session and confirm that enforcement is active.
    """
    assert db_session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


# Verify that the application database enables SQLite foreign-key enforcement.
def test_application_engine_enables_foreign_keys() -> None:
    """
    Verify that ATLAS enables foreign-key enforcement on application connections.

    Open a connection through the application's SQLAlchemy engine and
    confirm that SQLite reports foreign-key enforcement as enabled.
    """
    with engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


# Verify that SQLite rejects associations referencing nonexistent assets.
def test_sqlite_rejects_association_with_missing_asset(
    db_session: Session,
) -> None:
    """
    Verify that SQLite enforces asset foreign-key constraints.

    Attempt to insert an association referencing a nonexistent asset
    and confirm that the database raises an IntegrityError.
    """
    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Test vulnerability",
        severity="HIGH",
    )
    db_session.add(vulnerability)
    db_session.commit()

    statement = asset_vulnerabilities.insert().values(
        hostname="MISSING-01",
        cve_id="CVE-2026-12345",
    )

    with pytest.raises(IntegrityError):
        db_session.execute(statement)
        db_session.commit()


# Verify that SQLite rejects associations referencing nonexistent vulnerabilities.
def test_sqlite_rejects_association_with_missing_vulnerability(
    db_session: Session,
) -> None:
    """
    Verify that SQLite enforces vulnerability foreign-key constraints.

    Attempt to insert an association referencing a nonexistent
    vulnerability and confirm that SQLite raises an IntegrityError.
    """
    asset: AssetRecord = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    db_session.add(asset)
    db_session.commit()

    statement = asset_vulnerabilities.insert().values(
        hostname="WEB-01",
        cve_id="CVE-2026-99999",
    )

    with pytest.raises(IntegrityError):
        db_session.execute(statement)
        db_session.commit()
