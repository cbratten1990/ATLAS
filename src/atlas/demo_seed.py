"""
Atomic demonstration database seeding utilities for ATLAS.

Populate an initialized ATLAS database with synthetic enterprise
assets, vulnerabilities, and asset-vulnerability associations.

Responsibilities:
    - Validate demonstration data before database insertion.
    - Detect conflicting asset and vulnerability records.
    - Preserve existing database records and relationships.
    - Prevent duplicate demonstration records.
    - Insert demonstration data within a single transaction.
    - Return structured insertion statistics.

Demonstration seeding is explicitly invoked and is never performed
automatically during application startup.
"""

from dataclasses import dataclass

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from atlas.api.schemas import AssetCreate, VulnerabilityCreate
from atlas.database import (
    AssetRecord,
    VulnerabilityRecord,
    initialize_database,
)
from atlas.demo_data import (
    DEMO_ASSETS,
    DEMO_ASSOCIATIONS,
    DEMO_VULNERABILITIES,
)

# =============================================================================
# DEMONSTRATION SEEDING EXCEPTIONS
# =============================================================================


# Represent invalid or conflicting demonstration data.
class DemoSeedError(ValueError):
    """
    Indicate that demonstration data cannot be seeded safely.

    Raised when dataset validation fails or existing database records
    conflict with the expected demonstration records.
    """


# =============================================================================
# DEMONSTRATION SEEDING RESULT
# =============================================================================


# Store immutable statistics describing a completed seed operation.
@dataclass(frozen=True, slots=True)
class DemoSeedResult:
    """
    Summarize the outcome of a successful demonstration seed operation.

    Attributes:
        assets_created: Number of newly inserted asset records.
        vulnerabilities_created: Number of newly inserted vulnerability
            records.
        associations_created: Number of newly established asset-
            vulnerability relationships.
    """

    assets_created: int
    vulnerabilities_created: int
    associations_created: int

    # Calculate the total number of newly created database entries.
    @property
    def total_created(self) -> int:
        """
        Return the combined number of records and associations created.
        """
        return (
            self.assets_created
            + self.vulnerabilities_created
            + self.associations_created
        )


# =============================================================================
# DEMONSTRATION DATA VALIDATION
# =============================================================================


# Validate demonstration records and their relationship references.
def validate_demo_dataset() -> None:
    """
    Validate the configured demonstration dataset.

    Reuse existing API creation schemas to enforce asset and
    vulnerability input constraints.

    Verify that identifiers and association pairs are unique and
    that every association references a defined demonstration asset
    and vulnerability.

    Raises:
        DemoSeedError: If duplicate identifiers or invalid association
            references are detected.
        ValidationError: If an asset or vulnerability violates its
            Pydantic creation schema.
    """
    hostnames: set[str] = set()
    cve_ids: set[str] = set()
    associations: set[tuple[str, str]] = set()

    # Validate asset records and detect duplicate hostnames.
    for hostname, ip_address, criticality in DEMO_ASSETS:
        validated_asset: AssetCreate = AssetCreate.model_validate(
            {
                "hostname": hostname,
                "ip_address": ip_address,
                "criticality": criticality,
            }
        )

        if (
            validated_asset.hostname != hostname
            or str(validated_asset.ip_address) != ip_address
        ):
            raise DemoSeedError(f"Noncanonical demonstration asset: {hostname}")

        if hostname in hostnames:
            raise DemoSeedError(f"Duplicate demonstration hostname: {hostname}")

        hostnames.add(hostname)

    # Validate vulnerability records and detect duplicate CVE identifiers.
    for cve_id, description, severity in DEMO_VULNERABILITIES:
        validated_vulnerability: VulnerabilityCreate = (
            VulnerabilityCreate.model_validate(
                {
                    "cve_id": cve_id,
                    "description": description,
                    "severity": severity,
                }
            )
        )

        if validated_vulnerability.description != description:
            raise DemoSeedError(f"Noncanonical demonstration description: {cve_id}")

        if not description.startswith("Synthetic demo:"):
            raise DemoSeedError(f"Missing synthetic demonstration label: {cve_id}")

        if cve_id in cve_ids:
            raise DemoSeedError(f"Duplicate demonstration CVE identifier: {cve_id}")

        cve_ids.add(cve_id)

    # Validate relationship references and detect duplicate associations.
    for hostname, cve_id in DEMO_ASSOCIATIONS:
        association: tuple[str, str] = (hostname, cve_id)

        if hostname not in hostnames:
            raise DemoSeedError(f"Unknown demonstration hostname: {hostname}")

        if cve_id not in cve_ids:
            raise DemoSeedError(f"Unknown demonstration CVE identifier: {cve_id}")

        if association in associations:
            raise DemoSeedError(f"Duplicate demonstration association: {association}")

        associations.add(association)


# =============================================================================
# DEMONSTRATION COLLISION PROTECTION
# =============================================================================


# Reject existing records that conflict with demonstration definitions.
def _validate_existing_records(session: Session) -> None:
    """
    Verify that existing records matching demonstration identifiers
    contain the expected demonstration values.

    Existing records are never overwritten. Conflicting records
    cause the seed operation to terminate before insertion.

    Args:
        session: Active SQLAlchemy database session.

    Raises:
        DemoSeedError: If an existing asset or vulnerability conflicts
            with its demonstration definition.
    """
    # Inspect existing asset records.
    for hostname, ip_address, criticality in DEMO_ASSETS:
        asset: AssetRecord | None = session.get(
            AssetRecord,
            hostname,
        )

        if asset is None:
            continue

        if asset.ip_address != ip_address or asset.criticality != criticality:
            raise DemoSeedError(
                f"Existing asset conflicts with demonstration data: {hostname}"
            )

    # Inspect existing vulnerability records.
    for cve_id, description, severity in DEMO_VULNERABILITIES:
        vulnerability: VulnerabilityRecord | None = session.get(
            VulnerabilityRecord,
            cve_id,
        )

        if vulnerability is None:
            continue

        if (
            vulnerability.description != description
            or vulnerability.severity != severity
        ):
            raise DemoSeedError(
                f"Existing vulnerability conflicts with demonstration data: {cve_id}"
            )


# =============================================================================
# DEMONSTRATION DATABASE SEEDING
# =============================================================================


# Populate the database using a single atomic data transaction.
def seed_demo_database(database_engine: Engine) -> DemoSeedResult:
    """
    Insert missing demonstration records and associations.

    Validate the demonstration dataset, initialize required database
    tables, and verify existing records before inserting new data.

    Perform all record and association insertions within a single
    SQLAlchemy transaction. Automatically roll back pending changes
    if an exception occurs.

    Repeated execution preserves matching records and associations
    without creating duplicates.

    Args:
        database_engine: SQLAlchemy engine identifying the target
            database.

    Returns:
        DemoSeedResult: Statistics describing newly created records
            and associations.

    Raises:
        DemoSeedError: If invalid or conflicting demonstration data
            is detected.
        ValidationError: If demonstration records violate their
            creation schemas.
        SQLAlchemyError: If database initialization or persistence
            fails.
    """
    # Validate static data before performing database operations.
    validate_demo_dataset()

    # Ensure required database tables exist.
    initialize_database(database_engine)

    # Initialize insertion statistics.
    assets_created: int = 0
    vulnerabilities_created: int = 0
    associations_created: int = 0

    # Maintain references to existing and newly created records.
    asset_records: dict[str, AssetRecord] = {}
    vulnerability_records: dict[str, VulnerabilityRecord] = {}

    # Manage the session and transaction through context managers.
    with Session(database_engine) as session, session.begin():
        # Detect conflicting records before inserting demonstration data.
        _validate_existing_records(session)

        # Retrieve or create demonstration assets.
        for hostname, ip_address, criticality in DEMO_ASSETS:
            asset: AssetRecord | None = session.get(
                AssetRecord,
                hostname,
            )

            if asset is None:
                asset = AssetRecord(
                    hostname=hostname,
                    ip_address=ip_address,
                    criticality=criticality,
                )

                session.add(asset)
                assets_created += 1

            asset_records[hostname] = asset

        # Retrieve or create demonstration vulnerabilities.
        for cve_id, description, severity in DEMO_VULNERABILITIES:
            vulnerability: VulnerabilityRecord | None = session.get(
                VulnerabilityRecord,
                cve_id,
            )

            if vulnerability is None:
                vulnerability = VulnerabilityRecord(
                    cve_id=cve_id,
                    description=description,
                    severity=severity,
                )

                session.add(vulnerability)
                vulnerabilities_created += 1

            vulnerability_records[cve_id] = vulnerability

        # Persist pending records without committing the transaction.
        session.flush()

        # Establish missing asset-vulnerability associations.
        for hostname, cve_id in DEMO_ASSOCIATIONS:
            associated_asset: AssetRecord = asset_records[hostname]

            associated_vulnerability: VulnerabilityRecord = vulnerability_records[
                cve_id
            ]

            if associated_vulnerability not in associated_asset.vulnerabilities:
                associated_asset.vulnerabilities.append(associated_vulnerability)

                associations_created += 1

    # Return statistics only after the transaction commits successfully.
    return DemoSeedResult(
        assets_created=assets_created,
        vulnerabilities_created=vulnerabilities_created,
        associations_created=associations_created,
    )
