"""
Tests for ATLAS database repository operations.

This module verifies that repository classes correctly interact
with SQLAlchemy sessions and persistent database records.

Test coverage includes:
    - Asset retrieval by hostname.
    - Handling nonexistent asset records.
    - Asset creation and duplicate hostname protection.
    - Asset criticality updates and deletion.
    - Vulnerability retrieval by CVE identifier.
    - Handling nonexistent vulnerability records.
    - Vulnerability creation and duplicate CVE protection.
    - Vulnerability severity updates and deletion.
    - Database persistence across independent SQLAlchemy sessions.
"""

from unittest.mock import patch

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, OperationalError, SAWarning
from sqlalchemy.orm import Session

from atlas.database import AssetRecord, VulnerabilityRecord, asset_vulnerabilities
from atlas.repositories import AssetRepository, VulnerabilityRepository

# =============================================================================
# ASSET REPOSITORY RETRIEVAL TESTS
# =============================================================================


def test_repository_get_existing_asset(db_session: Session) -> None:
    """
    Verify that AssetRepository retrieves an existing asset by hostname.
    """
    asset = AssetRecord(
        hostname="REPO-SERVER-01",
        ip_address="10.0.0.100",
        criticality="high",
    )
    db_session.add(asset)
    db_session.commit()

    repository = AssetRepository(session=db_session)
    retrieved_asset = repository.get_asset("REPO-SERVER-01")

    assert retrieved_asset is not None
    assert retrieved_asset.hostname == "REPO-SERVER-01"
    assert retrieved_asset.ip_address == "10.0.0.100"
    assert retrieved_asset.criticality == "high"


def test_repository_get_nonexistent_asset(db_session: Session) -> None:
    """
    Verify that retrieving a nonexistent asset returns None.
    """
    repository = AssetRepository(session=db_session)
    retrieved_asset = repository.get_asset("UNKNOWN-REPO-SERVER")

    assert retrieved_asset is None


# =============================================================================
# ASSET REPOSITORY CREATION TESTS
# =============================================================================


def test_repository_add_asset(db_session: Session) -> None:
    """
    Verify that AssetRepository.add_asset persists a new asset record.
    """
    asset = AssetRecord(
        hostname="NEW-REPO-SERVER-01",
        ip_address="10.0.0.110",
        criticality="critical",
    )
    repository = AssetRepository(session=db_session)
    saved_asset = repository.add_asset(asset)
    assert saved_asset is asset

    test_engine = db_session.get_bind()

    with Session(test_engine) as new_session:
        retrieved_asset = new_session.get(AssetRecord, "NEW-REPO-SERVER-01")

        assert retrieved_asset is not None
        assert retrieved_asset.hostname == "NEW-REPO-SERVER-01"
        assert retrieved_asset.ip_address == "10.0.0.110"
        assert retrieved_asset.criticality == "critical"


def test_repository_add_duplicate_hostname(db_session: Session) -> None:
    """
    Verify that adding a duplicate hostname raises an IntegrityError.
    """
    asset = AssetRecord(
        hostname="DUPLICATE-REPO-01",
        ip_address="10.0.0.10",
        criticality="high",
    )
    repository = AssetRepository(session=db_session)
    repository.add_asset(asset)

    asset_2 = AssetRecord(
        hostname="DUPLICATE-REPO-01",
        ip_address="10.0.0.99",
        criticality="low",
    )
    test_engine = db_session.get_bind()

    with Session(test_engine) as duplicate_session:
        # Step 6: Create a repository using the new session.
        second_repository = AssetRepository(session=duplicate_session)

        # Step 7: Verify that inserting the duplicate raises IntegrityError.
        with pytest.raises(IntegrityError):
            second_repository.add_asset(asset_2)

        # Step 8: Roll back the failed transaction.
        duplicate_session.rollback()


# Verify that a failed asset insertion does not leave the session unusable.
def test_add_duplicate_asset_preserves_session_usability(
    db_session: Session,
) -> None:
    """
    Verify that the repository recovers after a duplicate asset insertion.

    Insert an asset, attempt to insert another asset with the same
    hostname, and confirm that the database session remains usable
    after the expected IntegrityError.
    """
    asset_repository = AssetRepository(session=db_session)

    # Insert the original asset successfully.
    original_asset = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )

    asset_repository.add_asset(original_asset)

    # Attempt to insert a duplicate primary key.
    duplicate_asset = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.20",
        criticality="LOW",
    )

    # The original record remains in this session's identity map.
    with pytest.warns(SAWarning, match="conflicts with persistent instance"):
        with pytest.raises(IntegrityError):
            asset_repository.add_asset(duplicate_asset)

    # Verify that the session can still execute database queries.
    remaining_asset = asset_repository.get_asset("WEB-01")

    assert remaining_asset is not None
    assert remaining_asset.ip_address == "192.168.1.10"


# =============================================================================
# ASSET REPOSITORY UPDATE TESTS
# =============================================================================


def test_repository_update_asset_criticality(db_session: Session) -> None:
    """
    Verify that updating an asset's criticality persists through the repository.
    """
    asset = AssetRecord(
        hostname="UPDATE-REPO-01",
        ip_address="10.0.0.120",
        criticality="low",
    )
    repository = AssetRepository(session=db_session)
    repository.add_asset(asset)
    updated_asset = repository.update_asset_criticality(
        hostname="UPDATE-REPO-01",
        criticality="critical",
    )
    assert updated_asset is not None

    test_engine = db_session.get_bind()

    with Session(test_engine) as new_session:
        retrieved_asset = new_session.get(AssetRecord, "UPDATE-REPO-01")

        assert retrieved_asset is not None
        assert retrieved_asset.hostname == "UPDATE-REPO-01"
        assert retrieved_asset.ip_address == "10.0.0.120"
        assert retrieved_asset.criticality == "critical"


def test_repository_update_nonexistent_asset(db_session: Session) -> None:
    """
    Verify that updating a nonexistent asset returns None.
    """
    repository = AssetRepository(session=db_session)
    attempted_update_asset = repository.update_asset_criticality(
        hostname="UNKNOWN-UPDATE-SERVER", criticality="critical"
    )
    asset_count = db_session.scalar(select(func.count()).select_from(AssetRecord))

    assert attempted_update_asset is None
    assert asset_count == 0


# Verify that a failed asset update rolls back pending database changes.
def test_asset_update_commit_failure_rolls_back(
    db_session: Session,
) -> None:
    """
    Verify that a failed asset update preserves the original record.

    Simulate an operational failure during transaction commit and
    confirm that the repository rolls back pending changes, propagates
    the original exception, and leaves the database session usable.
    """
    repository: AssetRepository = AssetRepository(
        session=db_session,
    )

    asset: AssetRecord = AssetRecord(
        hostname="TRANSACTION-TEST-01",
        ip_address="192.168.1.100",
        criticality="HIGH",
    )

    repository.add_asset(asset)

    # Construct a simulated database operational failure.
    commit_error: OperationalError = OperationalError(
        statement=None,
        params=None,
        orig=RuntimeError("Simulated database commit failure"),
    )

    # Simulate a failed commit while preserving real rollback behavior.
    with patch.object(
        db_session,
        "commit",
        side_effect=commit_error,
    ):
        with patch.object(
            db_session,
            "rollback",
            wraps=db_session.rollback,
        ) as rollback_mock:
            with pytest.raises(OperationalError) as exc_info:
                repository.update_asset_criticality(
                    hostname="TRANSACTION-TEST-01",
                    criticality="LOW",
                )

            rollback_mock.assert_called_once()

    # Verify that the original exception was propagated.
    assert exc_info.value is commit_error

    # Verify that the original record remains unchanged.
    retrieved_asset: AssetRecord | None = repository.get_asset(
        hostname="TRANSACTION-TEST-01",
    )

    assert retrieved_asset is not None
    assert retrieved_asset.criticality == "HIGH"

    # Verify that the recovered session supports subsequent writes.
    updated_asset: AssetRecord | None = repository.update_asset_criticality(
        hostname="TRANSACTION-TEST-01",
        criticality="MEDIUM",
    )

    assert updated_asset is not None
    assert updated_asset.criticality == "MEDIUM"


# =============================================================================
# ASSET REPOSITORY DELETION TESTS
# =============================================================================


def test_repository_delete_existing_asset(db_session: Session) -> None:
    """
    Verify that deleting an existing asset removes it from the database.
    """
    asset = AssetRecord(
        hostname="DELETE-REPO-01",
        ip_address="10.0.0.130",
        criticality="medium",
    )
    repository = AssetRepository(session=db_session)
    repository.add_asset(asset)
    deleted = repository.delete_asset("DELETE-REPO-01")
    assert deleted is True

    test_engine = db_session.get_bind()

    with Session(test_engine) as new_session:
        retrieved_asset = new_session.get(AssetRecord, "DELETE-REPO-01")
        assert retrieved_asset is None


def test_repository_delete_nonexistent_asset(db_session: Session) -> None:
    """
    Verify that deleting a nonexistent asset returns False.
    """
    repository = AssetRepository(session=db_session)
    deleted = repository.delete_asset("UNKNOWN-DELETE-SERVER")
    assert deleted is False

    asset_count = db_session.scalar(select(func.count()).select_from(AssetRecord))
    assert asset_count == 0


# =============================================================================
# ASSET DELETION RELATIONSHIP INTEGRITY TESTS
# =============================================================================


# Verify that deleting an asset removes its association but preserves the vulnerability.
def test_delete_asset_preserves_associated_vulnerability(
    db_session: Session,
) -> None:
    """
    Verify that deleting an asset preserves its vulnerability record.

    Create an asset and an associated vulnerability, delete the asset
    through AssetRepository, and confirm that the association is
    removed without deleting the vulnerability itself.
    """
    # Create the asset and vulnerability records.
    asset = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )

    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Test vulnerability",
        severity="HIGH",
    )

    db_session.add_all([asset, vulnerability])
    db_session.commit()

    # Initialize repositories using the isolated test session.
    asset_repository = AssetRepository(session=db_session)
    vulnerability_repository = VulnerabilityRepository(session=db_session)

    # Associate the vulnerability with the asset.
    assigned = asset_repository.assign_vulnerability(
        "WEB-01",
        "CVE-2026-12345",
    )

    assert assigned is True

    # Delete the asset through the repository.
    deleted = asset_repository.delete_asset("WEB-01")

    assert deleted is True

    # Verify that the asset no longer exists.
    assert asset_repository.get_asset("WEB-01") is None

    # Verify that the vulnerability record still exists.
    remaining_vulnerability = vulnerability_repository.get_vulnerability(
        "CVE-2026-12345"
    )

    assert remaining_vulnerability is not None
    assert remaining_vulnerability.cve_id == "CVE-2026-12345"

    # Query the association table for references to the deleted asset.
    statement = select(asset_vulnerabilities).where(
        asset_vulnerabilities.c.hostname == "WEB-01"
    )

    remaining_associations = db_session.execute(statement).all()

    assert remaining_associations == []


# Verify that deleting one asset preserves another asset's shared vulnerability.
def test_delete_asset_preserves_shared_vulnerability(
    db_session: Session,
) -> None:
    """
    Verify that deleting an asset preserves shared vulnerability relationships.

    Associate one vulnerability with two assets, delete the first
    asset, and confirm that the second asset retains its association
    and the vulnerability record remains in the database.
    """
    asset_1 = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    asset_2 = AssetRecord(
        hostname="DB-01",
        ip_address="192.168.1.20",
        criticality="CRITICAL",
    )
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Test shared vulnerability",
        severity="HIGH",
    )
    db_session.add_all([asset_1, asset_2, vulnerability])
    db_session.commit()
    asset_repository = AssetRepository(session=db_session)
    vulnerability_repository = VulnerabilityRepository(session=db_session)

    assign_vulnerability_attempt_1 = asset_repository.assign_vulnerability(
        hostname="WEB-01",
        cve_id="CVE-2026-12345",
    )
    assign_vulnerability_attempt_2 = asset_repository.assign_vulnerability(
        hostname="DB-01",
        cve_id="CVE-2026-12345",
    )

    # Verify that both vulnerability assignments succeeded.
    assert assign_vulnerability_attempt_1 is True
    assert assign_vulnerability_attempt_2 is True

    # Delete the first asset.
    deleted = asset_repository.delete_asset(hostname="WEB-01")

    assert deleted is True

    # Verify that only the intended asset was deleted.
    assert asset_repository.get_asset("WEB-01") is None
    assert asset_repository.get_asset("DB-01") is not None

    # Verify that the shared vulnerability record still exists.
    assert (
        vulnerability_repository.get_vulnerability(
            cve_id="CVE-2026-12345",
        )
        is not None
    )

    # Verify that the surviving asset retains its vulnerability.
    remaining_vulnerabilities = asset_repository.get_asset_vulnerabilities("DB-01")

    assert remaining_vulnerabilities is not None
    remaining_cve_ids = [
        vulnerability.cve_id for vulnerability in remaining_vulnerabilities
    ]

    assert "CVE-2026-12345" in remaining_cve_ids


# Verify that deleting a vulnerability preserves its associated asset.
def test_delete_vulnerability_preserves_associated_asset(
    db_session: Session,
) -> None:
    """
    Verify that vulnerability deletion preserves associated asset records.

    Create an asset with an assigned vulnerability, delete the
    vulnerability through VulnerabilityRepository, and confirm
    that the asset remains without the deleted association.
    """
    asset = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Test vulnerability",
        severity="HIGH",
    )
    db_session.add_all([asset, vulnerability])
    db_session.commit()

    asset_repository = AssetRepository(session=db_session)
    vulnerability_repository = VulnerabilityRepository(session=db_session)

    assert (
        asset_repository.assign_vulnerability(
            hostname="WEB-01",
            cve_id="CVE-2026-12345",
        )
        is True
    )
    assert (
        vulnerability_repository.delete_vulnerability(
            cve_id="CVE-2026-12345",
        )
        is True
    )
    assert (
        vulnerability_repository.get_vulnerability(
            cve_id="CVE-2026-12345",
        )
        is None
    )
    assert (
        asset_repository.get_asset(
            hostname="WEB-01",
        )
        is not None
    )
    assert (
        asset_repository.get_asset_vulnerabilities(
            hostname="WEB-01",
        )
        == []
    )


# Verify that deleting a shared vulnerability preserves all associated assets.
def test_delete_shared_vulnerability_preserves_assets(
    db_session: Session,
) -> None:
    """
    Verify that deleting a shared vulnerability preserves associated assets.

    Associate one vulnerability with two assets, delete the vulnerability,
    and confirm that both assets remain without the deleted association.
    """
    asset_1 = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    asset_2 = AssetRecord(
        hostname="DB-01",
        ip_address="192.168.1.20",
        criticality="CRITICAL",
    )
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Test shared vulnerability",
        severity="HIGH",
    )
    db_session.add_all([asset_1, asset_2, vulnerability])
    db_session.commit()

    asset_repository = AssetRepository(session=db_session)
    vulnerability_repository = VulnerabilityRepository(session=db_session)

    assert (
        asset_repository.assign_vulnerability(
            hostname="WEB-01",
            cve_id="CVE-2026-12345",
        )
        is True
    )
    assert (
        asset_repository.assign_vulnerability(
            hostname="DB-01",
            cve_id="CVE-2026-12345",
        )
        is True
    )

    assert (
        vulnerability_repository.delete_vulnerability(
            cve_id="CVE-2026-12345",
        )
        is True
    )
    assert (
        vulnerability_repository.get_vulnerability(
            cve_id="CVE-2026-12345",
        )
        is None
    )

    assert (
        asset_repository.get_asset(
            hostname="WEB-01",
        )
        is not None
    )
    assert (
        asset_repository.get_asset(
            hostname="DB-01",
        )
        is not None
    )

    assert asset_repository.get_asset_vulnerabilities("WEB-01") == []
    assert asset_repository.get_asset_vulnerabilities("DB-01") == []


# =============================================================================
# ASSET VULNERABILITY RETRIEVAL TESTS
# =============================================================================


def test_get_asset_with_vulnerabilities(db_session: Session) -> None:
    """
    Verify that the repository retrieves an asset and its vulnerabilities.

    Create a persistent asset and vulnerability, associate the two
    records, and retrieve the asset through the repository.

    Confirm that the returned asset matches the requested hostname
    and contains the expected associated vulnerability.
    """
    asset = AssetRecord(
        hostname="WEB-SERVER-01",
        ip_address="192.168.1.10",
        criticality="high",
    )
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Test vulnerability",
        severity="HIGH",
    )
    asset.vulnerabilities.append(vulnerability)
    db_session.add_all([asset, vulnerability])
    db_session.commit()
    repository = AssetRepository(session=db_session)
    retrieved_asset = repository.get_asset_with_vulnerabilities("WEB-SERVER-01")

    assert retrieved_asset is not None
    assert retrieved_asset.hostname == "WEB-SERVER-01"
    assert len(retrieved_asset.vulnerabilities) == 1
    assert retrieved_asset.vulnerabilities[0].cve_id == "CVE-2026-12345"


# Verify that retrieving a nonexistent asset returns None.
def test_get_asset_with_vulnerabilities_missing(db_session: Session) -> None:
    """
    Verify that the repository handles nonexistent assets correctly.

    Attempt to retrieve an asset using a hostname that does not
    exist in the database.

    Confirm that the repository returns None rather than raising
    an exception or returning an unrelated asset record.
    """
    repository = AssetRepository(session=db_session)
    result = repository.get_asset_with_vulnerabilities("MISSING-SERVER")

    assert result is None


# Verify that an asset without vulnerabilities is retrieved correctly.
def test_get_asset_with_vulnerabilities_empty(db_session: Session) -> None:
    """
    Verify that an asset with no vulnerabilities is retrieved correctly.

    Create and persist an asset without associating any vulnerability
    records, then retrieve it using the repository.

    Confirm that the asset exists, its hostname matches the requested
    value, and its vulnerability collection is empty.
    """
    asset = AssetRecord(
        hostname="CLEAN-SERVER",
        ip_address="192.168.1.50",
        criticality="low",
    )
    db_session.add(asset)
    db_session.commit()
    repository = AssetRepository(session=db_session)
    retrieved_asset = repository.get_asset_with_vulnerabilities("CLEAN-SERVER")

    assert retrieved_asset is not None
    assert retrieved_asset.hostname == "CLEAN-SERVER"
    assert retrieved_asset.vulnerabilities == []


# Verify that criticality filtering returns only matching assets in hostname order.
def test_get_assets_by_criticality_returns_matching_assets(db_session: Session) -> None:
    """
    Verify that the repository filters assets by criticality.

    Confirm that matching records are returned in alphabetical hostname
    order and that assets with other criticality levels are excluded.
    """
    asset_1 = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    asset_2 = AssetRecord(
        hostname="DB-01",
        ip_address="10.0.0.5",
        criticality="HIGH",
    )
    asset_3 = AssetRecord(
        hostname="PC-01",
        ip_address="192.168.1.100",
        criticality="LOW",
    )
    db_session.add_all([asset_1, asset_2, asset_3])
    db_session.commit()

    repository = AssetRepository(session=db_session)
    assets_by_criticality = repository.get_assets_by_criticality("HIGH")

    assert len(assets_by_criticality) == 2

    actual_hostnames = [asset.hostname for asset in assets_by_criticality]

    assert actual_hostnames == ["DB-01", "WEB-01"]


# Verify that criticality filtering returns an empty list when no assets match.
def test_get_assets_by_criticality_returns_empty_list(db_session: Session) -> None:
    """
    Verify that filtering by an unmatched criticality returns no assets.

    Confirm that the repository returns an empty list when assets exist
    but none have the requested criticality classification.
    """
    asset = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    db_session.add(asset)
    db_session.commit()
    repository = AssetRepository(session=db_session)
    assets_by_criticality = repository.get_assets_by_criticality("CRITICAL")

    assert assets_by_criticality == []


# =============================================================================
# VULNERABILITY REPOSITORY RETRIEVAL TESTS
# =============================================================================


def test_repository_get_existing_vulnerability(db_session: Session) -> None:
    """
    Verify that the vulnerability repository retrieves an existing CVE.
    """
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2025-44444",
        description="SQL injection vulnerability",
        severity="high",
    )
    db_session.add(vulnerability)
    db_session.commit()

    repository = VulnerabilityRepository(session=db_session)
    retrieved_vulnerability = repository.get_vulnerability("CVE-2025-44444")

    assert retrieved_vulnerability is not None
    assert retrieved_vulnerability.cve_id == "CVE-2025-44444"
    assert retrieved_vulnerability.description == "SQL injection vulnerability"
    assert retrieved_vulnerability.severity == "high"


def test_repository_get_nonexistent_vulnerability(db_session: Session) -> None:
    """
    Verify that retrieving an unknown CVE through the repository
    returns None.
    """
    repository = VulnerabilityRepository(session=db_session)
    unknown_vulnerability = repository.get_vulnerability(cve_id="CVE-2025-33333")

    assert unknown_vulnerability is None


# =============================================================================
# VULNERABILITY REPOSITORY CREATION TESTS
# =============================================================================


def test_repository_add_vulnerability(db_session: Session) -> None:
    """
    Verify that adding a vulnerability through the repository
    persists the record across independent database sessions.
    """
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2025-22222",
        description="Remote code execution vulnerability",
        severity="critical",
    )
    repository = VulnerabilityRepository(session=db_session)
    retrieved_vulnerability = repository.add_vulnerability(vulnerability)
    assert retrieved_vulnerability is vulnerability

    test_engine = db_session.get_bind()

    with Session(test_engine) as verification_session:
        retrieved_vulnerability_2 = verification_session.get(
            VulnerabilityRecord, "CVE-2025-22222"
        )

        assert retrieved_vulnerability_2 is not None
        assert retrieved_vulnerability_2.cve_id == "CVE-2025-22222"
        assert (
            retrieved_vulnerability_2.description
            == "Remote code execution vulnerability"
        )
        assert retrieved_vulnerability_2.severity == "critical"


def test_repository_duplicate_cve_raises_integrity_error(db_session: Session) -> None:
    """
    Verify that inserting a duplicate CVE through the repository
    raises an IntegrityError without causing a session identity conflict.
    """
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2025-11111",
        description="Original vulnerability",
        severity="medium",
    )

    repository = VulnerabilityRepository(session=db_session)
    repository.add_vulnerability(vulnerability)

    vulnerability_2 = VulnerabilityRecord(
        cve_id="CVE-2025-11111",
        description="Duplicate vulnerability",
        severity="critical",
    )

    test_engine = db_session.get_bind()

    with Session(test_engine) as duplicate_session:
        duplicate_repository = VulnerabilityRepository(session=duplicate_session)

        with pytest.raises(IntegrityError):
            duplicate_repository.add_vulnerability(vulnerability_2)

        duplicate_session.rollback()


# Verify that duplicate vulnerability insertion does not break the database session.
def test_add_duplicate_vulnerability_preserves_session_usability(
    db_session: Session,
) -> None:
    """
    Verify that the session recovers after duplicate vulnerability insertion.

    Insert a vulnerability, attempt to insert another with the same
    CVE identifier, and confirm that the original record remains
    accessible after the failed transaction.
    """
    repository = VulnerabilityRepository(session=db_session)
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Original vulnerability",
        severity="HIGH",
    )
    db_session.add(vulnerability)
    db_session.commit()

    vulnerability_duplicate = VulnerabilityRecord(
        cve_id="CVE-2026-12345",
        description="Duplicate vulnerability",
        severity="LOW",
    )

    # The original record remains in this session's identity map.
    with pytest.warns(SAWarning, match="conflicts with persistent instance"):
        with pytest.raises(IntegrityError):
            repository.add_vulnerability(vulnerability_duplicate)

    original_vulnerability = repository.get_vulnerability(
        cve_id="CVE-2026-12345",
    )

    assert original_vulnerability is not None
    assert original_vulnerability.description == "Original vulnerability"
    assert original_vulnerability.severity == "HIGH"


# =============================================================================
# VULNERABILITY REPOSITORY UPDATE TESTS
# =============================================================================


def test_repository_update_vulnerability_severity(db_session: Session) -> None:
    """
    Verify that updating vulnerability severity through the repository
    persists the change across independent database sessions.
    """
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2025-66666",
        description="Authentication bypass vulnerability",
        severity="medium",
    )
    db_session.add(vulnerability)
    db_session.commit()
    repository = VulnerabilityRepository(session=db_session)
    updated_vulnerability = repository.update_vulnerability_severity(
        cve_id="CVE-2025-66666",
        severity="critical",
    )
    assert updated_vulnerability is not None
    assert updated_vulnerability.severity == "critical"

    test_engine = db_session.get_bind()

    with Session(test_engine) as verification_session:
        retrieved_vulnerability = verification_session.get(
            VulnerabilityRecord, "CVE-2025-66666"
        )

        assert retrieved_vulnerability is not None
        assert retrieved_vulnerability.cve_id == "CVE-2025-66666"
        assert (
            retrieved_vulnerability.description == "Authentication bypass vulnerability"
        )
        assert retrieved_vulnerability.severity == "critical"


def test_repository_update_nonexistent_vulnerability(db_session: Session) -> None:
    """
    Verify that updating a nonexistent vulnerability returns None
    without creating a new database record.
    """
    repository = VulnerabilityRepository(session=db_session)
    attempted_update = repository.update_vulnerability_severity(
        cve_id="CVE-2025-00000",
        severity="critical",
    )
    assert attempted_update is None

    vulnerability_count = db_session.scalar(
        select(func.count()).select_from(VulnerabilityRecord)
    )
    assert vulnerability_count == 0


# =============================================================================
# VULNERABILITY REPOSITORY DELETION TESTS
# =============================================================================


def test_repository_delete_existing_vulnerability(db_session: Session) -> None:
    """
    Verify that deleting an existing vulnerability through the
    repository removes it from persistent database storage.
    """
    vulnerability = VulnerabilityRecord(
        cve_id="CVE-2025-77777",
        description="Privilege escalation vulnerability",
        severity="high",
    )
    repository = VulnerabilityRepository(session=db_session)
    repository.add_vulnerability(vulnerability)
    deleted = repository.delete_vulnerability("CVE-2025-77777")
    assert deleted is True

    test_engine = db_session.get_bind()

    with Session(test_engine) as verification_session:
        deleted_vulnerability = verification_session.get(
            VulnerabilityRecord, "CVE-2025-77777"
        )
        assert deleted_vulnerability is None


def test_repository_delete_nonexistent_vulnerability(db_session: Session) -> None:
    """
    Verify that deleting a nonexistent vulnerability returns False
    without modifying the database.
    """
    repository = VulnerabilityRepository(session=db_session)
    deleted = repository.delete_vulnerability("CVE-2025-00001")
    assert deleted is False

    vulnerability_count = db_session.scalar(
        select(func.count()).select_from(VulnerabilityRecord)
    )
    assert vulnerability_count == 0


# Verify that a failed vulnerability deletion preserves the record.
def test_vulnerability_delete_commit_failure_rolls_back(
    db_session: Session,
) -> None:
    """
    Verify that a failed vulnerability deletion preserves its record.

    Simulate an operational failure during transaction commit and
    confirm that the repository rolls back the pending deletion,
    propagates the original exception, and leaves the session usable.
    """
    repository: VulnerabilityRepository = VulnerabilityRepository(
        session=db_session,
    )

    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id="CVE-2026-99999",
        description="Transaction recovery test vulnerability",
        severity="HIGH",
    )

    repository.add_vulnerability(vulnerability)

    # Construct a simulated database operational failure.
    commit_error: OperationalError = OperationalError(
        statement=None,
        params=None,
        orig=RuntimeError("Simulated database commit failure"),
    )

    # Simulate a failed commit while preserving real rollback behavior.
    with patch.object(
        db_session,
        "commit",
        side_effect=commit_error,
    ):
        with patch.object(
            db_session,
            "rollback",
            wraps=db_session.rollback,
        ) as rollback_mock:
            with pytest.raises(OperationalError) as exc_info:
                repository.delete_vulnerability(
                    cve_id="CVE-2026-99999",
                )

            rollback_mock.assert_called_once()

    # Verify that the original exception was propagated.
    assert exc_info.value is commit_error

    # Verify that the failed deletion preserved the original record.
    retrieved_vulnerability: VulnerabilityRecord | None = repository.get_vulnerability(
        cve_id="CVE-2026-99999",
    )

    assert retrieved_vulnerability is not None
    assert retrieved_vulnerability.severity == "HIGH"

    # Verify that the recovered session supports subsequent deletions.
    deleted: bool = repository.delete_vulnerability(
        cve_id="CVE-2026-99999",
    )

    assert deleted is True
    assert repository.get_vulnerability("CVE-2026-99999") is None
