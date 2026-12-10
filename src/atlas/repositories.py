"""
Database repository classes for ATLAS persistent storage.

This module provides reusable database operations for managing
application records through SQLAlchemy ORM sessions.

Repositories separate database access logic from application
business logic, improving maintainability, testing, and reuse.

Classes:
    AssetRepository: Manages persistent asset records.
    VulnerabilityRepository: Manages persistent vulnerability records.
"""

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from atlas.database import AssetRecord, VulnerabilityRecord

# =============================================================================
# DATABASE TRANSACTION UTILITIES
# =============================================================================


# Commit a database transaction and recover the session if the commit fails.
def _commit_transaction(session: Session) -> None:
    """
    Commit pending database changes within a SQLAlchemy session.

    Roll back the transaction if SQLAlchemy raises an exception
    during the commit operation, allowing the session to recover
    from the failed transaction when rollback succeeds.

    Args:
        session: Active SQLAlchemy database session containing
            pending database changes.

    Raises:
        SQLAlchemyError: If the database transaction cannot be
            committed successfully.
    """
    try:
        session.commit()
    except SQLAlchemyError:
        session.rollback()
        raise


# =============================================================================
# ASSET REPOSITORY
# =============================================================================


class AssetRepository:
    """
    Manage persistent asset records using a SQLAlchemy session.

    Provides reusable operations for creating, retrieving,
    updating, and deleting assets stored in the database.

    Attributes:
        session (Session): SQLAlchemy session used for database operations.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize the repository with an existing database session.

        Args:
            session (Session): Active SQLAlchemy session.
        """
        self.session: Session = session

    def get_asset(self, hostname: str) -> AssetRecord | None:
        """
        Retrieve an asset record by its hostname.

        Args:
            hostname (str): Unique hostname identifying the asset.

        Returns:
            AssetRecord | None: Matching asset record, or None if absent.
        """
        return self.session.get(AssetRecord, hostname)

    def add_asset(self, asset: AssetRecord) -> AssetRecord:
        """
        Add a new asset record to the database.

        Args:
            asset (AssetRecord): Asset record to persist.

        Returns:
            AssetRecord: The persisted asset record.

        Raises:
            IntegrityError: If insertion violates a database constraint.
                The failed transaction is rolled back.
        """
        self.session.add(asset)
        _commit_transaction(self.session)

        return asset

    def update_asset_criticality(
        self,
        hostname: str,
        criticality: str,
    ) -> AssetRecord | None:
        """
        Update the criticality of an existing asset record.

        Args:
            hostname (str): Hostname identifying the asset.
            criticality (str): New criticality value.

        Returns:
            AssetRecord | None: Updated asset, or None if not found.
        """
        asset_record: AssetRecord | None = self.get_asset(hostname)
        if asset_record is None:
            return None

        asset_record.criticality = criticality
        _commit_transaction(self.session)

        return asset_record

    def delete_asset(self, hostname: str) -> bool:
        """
        Delete an existing asset record by hostname.

        Args:
            hostname (str): Hostname identifying the asset to delete.

        Returns:
            bool: True if deleted, False if the asset was not found.
        """
        asset_for_deletion: AssetRecord | None = self.get_asset(hostname)
        if asset_for_deletion is None:
            return False

        self.session.delete(asset_for_deletion)
        _commit_transaction(self.session)

        return True

    def assign_vulnerability(
        self,
        hostname: str,
        cve_id: str,
    ) -> bool:
        """
        Associate an existing vulnerability with an existing asset.

        Return True when the association is created successfully.
        Return False when either record does not exist or the
        association already exists.
        """
        asset: AssetRecord | None = self.get_asset(hostname)
        if asset is None:
            return False

        vulnerability: VulnerabilityRecord | None = self.session.get(
            VulnerabilityRecord, cve_id
        )
        if vulnerability is None:
            return False

        if vulnerability in asset.vulnerabilities:
            return False

        asset.vulnerabilities.append(vulnerability)
        _commit_transaction(self.session)
        return True

    def remove_vulnerability(
        self,
        hostname: str,
        cve_id: str,
    ) -> bool:
        """
        Remove an existing vulnerability association from an asset.

        Return True when the association is removed successfully.
        Return False when either record does not exist or the
        association does not exist.
        """
        retrieved_asset: AssetRecord | None = self.get_asset(hostname)
        if retrieved_asset is None:
            return False

        retrieved_vulnerability: VulnerabilityRecord | None = self.session.get(
            VulnerabilityRecord, cve_id
        )
        if retrieved_vulnerability is None:
            return False

        if retrieved_vulnerability not in retrieved_asset.vulnerabilities:
            return False

        retrieved_asset.vulnerabilities.remove(retrieved_vulnerability)
        _commit_transaction(self.session)
        return True

    def get_asset_vulnerabilities(
        self,
        hostname: str,
    ) -> list[VulnerabilityRecord] | None:
        """
        Retrieve all vulnerabilities associated with an asset.

        Return a list of VulnerabilityRecord objects when the asset
        exists, or None when the asset does not exist.
        """
        asset: AssetRecord | None = self.get_asset(hostname)
        if asset is None:
            return None

        return list(asset.vulnerabilities)

    # Retrieve all stored assets in a predictable hostname order.
    def get_all_assets(self) -> list[AssetRecord]:
        """
        Retrieve every asset record from the database.

        Return an empty list when no assets exist.
        """
        statement = select(AssetRecord).order_by(AssetRecord.hostname)

        return list(self.session.scalars(statement).all())

    # Retrieve all assets matching a specified criticality level.
    def get_assets_by_criticality(self, criticality: str) -> list[AssetRecord]:
        """
        Retrieve asset records matching the specified criticality level.

        Args:
            criticality: The criticality classification to filter by.

        Returns:
            A list of AssetRecord objects whose criticality matches the
            requested classification. Returns an empty list when no
            matching assets exist.
        """
        statement = (
            select(AssetRecord)
            .order_by(AssetRecord.hostname)
            .where(AssetRecord.criticality == criticality)
        )

        return list(self.session.scalars(statement).all())

    # Retrieve an asset together with its associated vulnerabilities.
    def get_asset_with_vulnerabilities(
        self,
        hostname: str,
    ) -> AssetRecord | None:
        """
        Retrieve an asset and eagerly load its associated vulnerabilities.

        Query the database for an asset matching the provided hostname
        and load its related vulnerability records using SQLAlchemy's
        selectinload strategy.

        Return the matching AssetRecord with its vulnerability
        collection populated, or None if the asset does not exist.
        """
        statement = (
            select(AssetRecord)
            .options(selectinload(AssetRecord.vulnerabilities))
            .where(AssetRecord.hostname == hostname)
        )
        result = self.session.execute(statement)

        return result.scalar_one_or_none()

    # Retrieve all assets with their associated vulnerabilities eagerly loaded.
    def get_all_assets_with_vulnerabilities(self) -> list[AssetRecord]:
        """
        Retrieve all assets and their associated vulnerabilities.

        Eagerly load vulnerability relationships to support
        inventory-wide risk analysis while minimizing additional
        database queries.

        Returns:
            list[AssetRecord]: All asset records with their associated
                vulnerabilities loaded. An empty list is returned
                when no assets exist.
        """
        statement = select(AssetRecord).options(
            selectinload(AssetRecord.vulnerabilities)
        )

        result = self.session.execute(statement)

        return list(result.scalars().all())


# =============================================================================
# VULNERABILITY REPOSITORY
# =============================================================================


class VulnerabilityRepository:
    """
    Manage persistent vulnerability records using a SQLAlchemy session.

    Provide reusable database operations for creating, retrieving,
    updating, and deleting security vulnerabilities tracked by ATLAS.

    Attributes:
        session (Session): SQLAlchemy session used for database operations.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize the vulnerability repository with an existing session.

        Args:
            session (Session): Active SQLAlchemy database session.
        """
        self.session: Session = session

    def get_vulnerability(self, cve_id: str) -> VulnerabilityRecord | None:
        """
        Retrieve a vulnerability record by its CVE identifier.

        Args:
            cve_id (str): Unique CVE identifier of the vulnerability.

        Returns:
            VulnerabilityRecord | None: Matching vulnerability record,
                or None if the CVE identifier is not found.
        """
        return self.session.get(VulnerabilityRecord, cve_id)

    def add_vulnerability(
        self,
        vulnerability: VulnerabilityRecord,
    ) -> VulnerabilityRecord:
        """
        Add a new vulnerability record to persistent storage.

        Args:
            vulnerability (VulnerabilityRecord): Vulnerability record to persist.

        Returns:
            VulnerabilityRecord: The vulnerability record added to the database.

        Raises:
            IntegrityError: If insertion violates a database constraint.
                The failed transaction is rolled back.
        """
        self.session.add(vulnerability)

        _commit_transaction(self.session)

        return vulnerability

    def update_vulnerability_severity(
        self,
        cve_id: str,
        severity: str,
    ) -> VulnerabilityRecord | None:
        """
        Update the severity of an existing vulnerability record.

        Args:
            cve_id (str): CVE identifier of the vulnerability.
            severity (str): New severity classification.

        Returns:
            VulnerabilityRecord | None: Updated vulnerability record,
                or None if the CVE identifier does not exist.
        """
        vulnerability: VulnerabilityRecord | None = self.get_vulnerability(cve_id)
        if vulnerability is None:
            return None

        vulnerability.severity = severity
        _commit_transaction(self.session)

        return vulnerability

    def delete_vulnerability(self, cve_id: str) -> bool:
        """
        Delete an existing vulnerability record by its CVE identifier.

        Args:
            cve_id (str): Unique CVE identifier of the vulnerability to delete.

        Returns:
            bool: True if the vulnerability was deleted,
                False if the vulnerability was not found.
        """
        vulnerability_for_deletion: VulnerabilityRecord | None = self.get_vulnerability(
            cve_id
        )
        if vulnerability_for_deletion is None:
            return False

        self.session.delete(vulnerability_for_deletion)
        _commit_transaction(self.session)

        return True

    # Retrieve all registered vulnerabilities in a consistent order.
    def get_all_vulnerabilities(self) -> list[VulnerabilityRecord]:
        """
        Retrieve every vulnerability stored in the ATLAS database.

        Query the vulnerability table using SQLAlchemy's select()
        statement and order the results alphabetically by CVE identifier.

        Return a list of VulnerabilityRecord objects.

        Return an empty list when no vulnerabilities are registered.
        """

        statement = select(VulnerabilityRecord).order_by(VulnerabilityRecord.cve_id)

        return list(self.session.scalars(statement).all())

    # Retrieve vulnerabilities matching a specified severity classification.
    def get_vulnerabilities_by_severity(
        self,
        severity: str,
    ) -> list[VulnerabilityRecord]:
        """
        Retrieve vulnerabilities matching a specified severity level.

        Query the vulnerability table using SQLAlchemy's select()
        statement and filter records by their severity classification.

        Order matching vulnerabilities alphabetically by CVE identifier
        to ensure consistent results.

        Return a list of matching VulnerabilityRecord objects.

        Return an empty list when no vulnerabilities match the severity.
        """

        statement = (
            select(VulnerabilityRecord)
            .where(VulnerabilityRecord.severity == severity)
            .order_by(VulnerabilityRecord.cve_id)
        )

        return list(self.session.scalars(statement).all())
