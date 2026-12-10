"""
Regression tests for ATLAS demonstration database seeding.

Verify that synthetic demonstration records are validated, inserted
atomically, and preserved across repeated seed operations.

Coverage:
    - Automatic database initialization.
    - Successful demonstration dataset insertion.
    - Idempotent seed operations.
    - Preservation of unrelated database records.
    - Recovery of missing demonstration records and associations.
    - Existing record collision protection.
    - Transaction rollback after persistence failures.
    - Demonstration dataset validation.
    - Risk assessment distribution.
    - Immutable insertion statistics.

All database operations use isolated temporary SQLite databases.
"""

from collections import Counter
from collections.abc import Generator
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from atlas.api.risk_adapter import generate_asset_risk_report_from_record
from atlas.database import (
    AssetRecord,
    VulnerabilityRecord,
    asset_vulnerabilities,
    initialize_database,
)
from atlas.demo_data import (
    DEMO_ASSETS,
    DEMO_ASSOCIATIONS,
    DEMO_VULNERABILITIES,
)
from atlas.demo_seed import (
    DemoSeedError,
    DemoSeedResult,
    seed_demo_database,
    validate_demo_dataset,
)

# =============================================================================
# DEMONSTRATION DATABASE FIXTURES
# =============================================================================


# Provide an isolated SQLite database engine for each test.
@pytest.fixture
def demo_engine(tmp_path: Path) -> Generator[Engine, None, None]:
    """
    Create an isolated, initially uninitialized SQLite database engine.

    Dispose of the engine after each test to release database resources.

    Args:
        tmp_path: Temporary directory supplied by pytest.

    Yields:
        Engine: Isolated SQLAlchemy database engine.
    """
    database_path: Path = tmp_path / "demo_test.db"

    test_engine: Engine = create_engine(f"sqlite:///{database_path.as_posix()}")

    try:
        yield test_engine
    finally:
        test_engine.dispose()


# =============================================================================
# DATABASE VERIFICATION UTILITIES
# =============================================================================


# Retrieve persisted record and association counts.
def _get_database_counts(
    database_engine: Engine,
) -> tuple[int, int, int]:
    """
    Return the number of persisted assets, vulnerabilities, and
    asset-vulnerability associations.

    Args:
        database_engine: Engine identifying the database to inspect.

    Returns:
        Tuple containing asset, vulnerability, and association counts.
    """
    with Session(database_engine) as session:
        asset_count: int = (
            session.scalar(select(func.count()).select_from(AssetRecord)) or 0
        )

        vulnerability_count: int = (
            session.scalar(select(func.count()).select_from(VulnerabilityRecord)) or 0
        )

        association_count: int = (
            session.scalar(select(func.count()).select_from(asset_vulnerabilities)) or 0
        )

    return asset_count, vulnerability_count, association_count


# =============================================================================
# SUCCESSFUL DEMONSTRATION SEEDING TESTS
# =============================================================================


# Verify automatic initialization and complete dataset insertion.
def test_seed_demo_database_success(demo_engine: Engine) -> None:
    """
    Verify that seeding initializes an empty database and persists
    every configured demonstration record and association.
    """
    assert inspect(demo_engine).get_table_names() == []

    result: DemoSeedResult = seed_demo_database(demo_engine)

    assert result.assets_created == 15
    assert result.vulnerabilities_created == 12
    assert result.associations_created == 25
    assert result.total_created == 52

    assert _get_database_counts(demo_engine) == (15, 12, 25)

    # Verify persisted record values and relationship references.
    with Session(demo_engine) as session:
        for hostname, ip_address, criticality in DEMO_ASSETS:
            asset: AssetRecord | None = session.get(
                AssetRecord,
                hostname,
            )

            assert asset is not None
            assert asset.ip_address == ip_address
            assert asset.criticality == criticality

        for cve_id, description, severity in DEMO_VULNERABILITIES:
            vulnerability: VulnerabilityRecord | None = session.get(
                VulnerabilityRecord,
                cve_id,
            )

            assert vulnerability is not None
            assert vulnerability.description == description
            assert vulnerability.severity == severity

        for hostname, cve_id in DEMO_ASSOCIATIONS:
            associated_asset: AssetRecord | None = session.get(
                AssetRecord,
                hostname,
            )

            assert associated_asset is not None

            associated_cve_ids: set[str] = {
                record.cve_id for record in associated_asset.vulnerabilities
            }

            assert cve_id in associated_cve_ids


# Verify repeated execution does not create duplicate records.
def test_seed_demo_database_is_idempotent(
    demo_engine: Engine,
) -> None:
    """
    Verify that repeated seed operations preserve existing
    demonstration records without inserting duplicates.
    """
    first_result: DemoSeedResult = seed_demo_database(demo_engine)
    second_result: DemoSeedResult = seed_demo_database(demo_engine)

    assert first_result.total_created == 52

    assert second_result.assets_created == 0
    assert second_result.vulnerabilities_created == 0
    assert second_result.associations_created == 0
    assert second_result.total_created == 0

    assert _get_database_counts(demo_engine) == (15, 12, 25)


# =============================================================================
# EXISTING DATABASE PRESERVATION TESTS
# =============================================================================


# Verify unrelated records and associations remain unchanged.
def test_seed_demo_database_preserves_existing_records(
    demo_engine: Engine,
) -> None:
    """
    Verify that demonstration seeding does not overwrite or remove
    unrelated assets, vulnerabilities, or existing relationships.
    """
    initialize_database(demo_engine)

    with Session(demo_engine) as session, session.begin():
        existing_asset: AssetRecord = AssetRecord(
            hostname="EXISTING-SERVER",
            ip_address="192.0.2.100",
            criticality="HIGH",
        )

        existing_vulnerability: VulnerabilityRecord = VulnerabilityRecord(
            cve_id="CVE-2026-90001",
            description="Existing test vulnerability.",
            severity="MEDIUM",
        )

        existing_asset.vulnerabilities.append(existing_vulnerability)

        session.add(existing_asset)

    result: DemoSeedResult = seed_demo_database(demo_engine)

    assert result.total_created == 52
    assert _get_database_counts(demo_engine) == (16, 13, 26)

    with Session(demo_engine) as session:
        retrieved_asset: AssetRecord | None = session.get(
            AssetRecord,
            "EXISTING-SERVER",
        )

        retrieved_vulnerability: VulnerabilityRecord | None = session.get(
            VulnerabilityRecord,
            "CVE-2026-90001",
        )

        assert retrieved_asset is not None
        assert retrieved_vulnerability is not None

        assert retrieved_asset.ip_address == "192.0.2.100"
        assert retrieved_asset.criticality == "HIGH"

        assert retrieved_vulnerability.description == ("Existing test vulnerability.")
        assert retrieved_vulnerability.severity == "MEDIUM"

        assert len(retrieved_asset.vulnerabilities) == 1
        assert retrieved_asset.vulnerabilities[0].cve_id == "CVE-2026-90001"


# Verify missing demonstration data can be restored.
def test_seed_demo_database_restores_missing_records(
    demo_engine: Engine,
) -> None:
    """
    Verify that reseeding restores missing demonstration records
    and relationships while preserving matching existing records.
    """
    seed_demo_database(demo_engine)

    with Session(demo_engine) as session, session.begin():
        asset: AssetRecord | None = session.get(
            AssetRecord,
            "LAB-TEST-01",
        )

        vulnerability: VulnerabilityRecord | None = session.get(
            VulnerabilityRecord,
            "CVE-2026-99999012",
        )

        assert asset is not None
        assert vulnerability is not None

        session.delete(asset)
        session.delete(vulnerability)

    assert _get_database_counts(demo_engine) == (14, 11, 23)

    result: DemoSeedResult = seed_demo_database(demo_engine)

    assert result.assets_created == 1
    assert result.vulnerabilities_created == 1
    assert result.associations_created == 2
    assert result.total_created == 4

    assert _get_database_counts(demo_engine) == (15, 12, 25)


# =============================================================================
# DEMONSTRATION COLLISION PROTECTION TESTS
# =============================================================================


# Verify conflicting asset records prevent demonstration insertion.
def test_seed_demo_database_rejects_asset_collision(
    demo_engine: Engine,
) -> None:
    """
    Verify that an existing hostname with conflicting asset values
    causes seeding to terminate without modifying persistent data.
    """
    initialize_database(demo_engine)

    with Session(demo_engine) as session, session.begin():
        conflicting_asset: AssetRecord = AssetRecord(
            hostname="DC-01",
            ip_address="192.0.2.200",
            criticality="LOW",
        )

        session.add(conflicting_asset)

    with pytest.raises(
        DemoSeedError,
        match="Existing asset conflicts with demonstration data",
    ):
        seed_demo_database(demo_engine)

    assert _get_database_counts(demo_engine) == (1, 0, 0)

    with Session(demo_engine) as session:
        asset: AssetRecord | None = session.get(
            AssetRecord,
            "DC-01",
        )

        assert asset is not None
        assert asset.ip_address == "192.0.2.200"
        assert asset.criticality == "LOW"
        assert asset.vulnerabilities == []


# Verify conflicting vulnerability records prevent demonstration insertion.
def test_seed_demo_database_rejects_vulnerability_collision(
    demo_engine: Engine,
) -> None:
    """
    Verify that an existing CVE identifier with conflicting
    vulnerability values prevents demonstration seeding.
    """
    initialize_database(demo_engine)

    with Session(demo_engine) as session, session.begin():
        conflicting_vulnerability: VulnerabilityRecord = VulnerabilityRecord(
            cve_id="CVE-2026-99999001",
            description="Existing conflicting vulnerability.",
            severity="LOW",
        )

        session.add(conflicting_vulnerability)

    with pytest.raises(
        DemoSeedError,
        match="Existing vulnerability conflicts with demonstration",
    ):
        seed_demo_database(demo_engine)

    assert _get_database_counts(demo_engine) == (0, 1, 0)

    with Session(demo_engine) as session:
        vulnerability: VulnerabilityRecord | None = session.get(
            VulnerabilityRecord,
            "CVE-2026-99999001",
        )

        assert vulnerability is not None
        assert vulnerability.description == ("Existing conflicting vulnerability.")
        assert vulnerability.severity == "LOW"


# =============================================================================
# DEMONSTRATION TRANSACTION ROLLBACK TESTS
# =============================================================================


# Verify failed association insertion rolls back all pending records.
def test_seed_demo_database_rolls_back_on_failure(
    demo_engine: Engine,
) -> None:
    """
    Simulate a database failure during association insertion.

    Verify that previously flushed demonstration assets and
    vulnerabilities are rolled back when the transaction fails.

    Confirm that unrelated records remain intact and that seeding
    can succeed after the simulated failure is removed.
    """
    initialize_database(demo_engine)

    with Session(demo_engine) as session, session.begin():
        existing_asset: AssetRecord = AssetRecord(
            hostname="PRESERVED-SERVER",
            ip_address="192.0.2.50",
            criticality="HIGH",
        )

        session.add(existing_asset)

    # Install a SQLite trigger that rejects association insertions.
    with demo_engine.begin() as connection:
        connection.execute(
            text(
                """
                CREATE TRIGGER reject_demo_association
                BEFORE INSERT ON asset_vulnerabilities
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Simulated association insertion failure'
                    );
                END
                """
            )
        )

    with pytest.raises(
        IntegrityError,
        match="Simulated association insertion failure",
    ):
        seed_demo_database(demo_engine)

    # Verify all demonstration insertions were rolled back.
    assert _get_database_counts(demo_engine) == (1, 0, 0)

    with Session(demo_engine) as session:
        preserved_asset: AssetRecord | None = session.get(
            AssetRecord,
            "PRESERVED-SERVER",
        )

        assert preserved_asset is not None
        assert preserved_asset.ip_address == "192.0.2.50"
        assert preserved_asset.criticality == "HIGH"

    # Remove the simulated failure and verify successful recovery.
    with demo_engine.begin() as connection:
        connection.execute(text("DROP TRIGGER reject_demo_association"))

    result: DemoSeedResult = seed_demo_database(demo_engine)

    assert result.total_created == 52
    assert _get_database_counts(demo_engine) == (16, 12, 25)


# =============================================================================
# DEMONSTRATION DATASET VALIDATION TESTS
# =============================================================================


# Verify the configured demonstration dataset passes runtime validation.
def test_validate_demo_dataset_success() -> None:
    """
    Verify that all configured demonstration records and
    associations satisfy runtime validation requirements.
    """
    validate_demo_dataset()


# Verify duplicate asset identifiers are rejected.
def test_validate_demo_dataset_rejects_duplicate_hostnames(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that duplicate demonstration hostnames cause
    dataset validation to fail.
    """
    monkeypatch.setattr(
        "atlas.demo_seed.DEMO_ASSETS",
        (*DEMO_ASSETS, DEMO_ASSETS[0]),
    )

    with pytest.raises(
        DemoSeedError,
        match="Duplicate demonstration hostname",
    ):
        validate_demo_dataset()


# Verify duplicate vulnerability identifiers are rejected.
def test_validate_demo_dataset_rejects_duplicate_cve_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that duplicate demonstration CVE identifiers
    cause dataset validation to fail.
    """
    monkeypatch.setattr(
        "atlas.demo_seed.DEMO_VULNERABILITIES",
        (*DEMO_VULNERABILITIES, DEMO_VULNERABILITIES[0]),
    )

    with pytest.raises(
        DemoSeedError,
        match="Duplicate demonstration CVE identifier",
    ):
        validate_demo_dataset()


# Verify duplicate relationship pairs are rejected.
def test_validate_demo_dataset_rejects_duplicate_associations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that duplicate asset-vulnerability association pairs
    cause dataset validation to fail.
    """
    monkeypatch.setattr(
        "atlas.demo_seed.DEMO_ASSOCIATIONS",
        (*DEMO_ASSOCIATIONS, DEMO_ASSOCIATIONS[0]),
    )

    with pytest.raises(
        DemoSeedError,
        match="Duplicate demonstration association",
    ):
        validate_demo_dataset()


# Verify associations cannot reference undefined demonstration assets.
def test_validate_demo_dataset_rejects_unknown_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that associations referencing undefined demonstration
    assets cause dataset validation to fail.
    """
    monkeypatch.setattr(
        "atlas.demo_seed.DEMO_ASSOCIATIONS",
        (
            *DEMO_ASSOCIATIONS,
            ("UNKNOWN-ASSET", DEMO_VULNERABILITIES[0][0]),
        ),
    )

    with pytest.raises(
        DemoSeedError,
        match="Unknown demonstration hostname",
    ):
        validate_demo_dataset()


# Verify associations cannot reference undefined vulnerabilities.
def test_validate_demo_dataset_rejects_unknown_cve_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify that associations referencing undefined demonstration
    vulnerabilities cause dataset validation to fail.
    """
    monkeypatch.setattr(
        "atlas.demo_seed.DEMO_ASSOCIATIONS",
        (
            *DEMO_ASSOCIATIONS,
            (DEMO_ASSETS[0][0], "CVE-2026-88888888"),
        ),
    )

    with pytest.raises(
        DemoSeedError,
        match="Unknown demonstration CVE identifier",
    ):
        validate_demo_dataset()


# =============================================================================
# DEMONSTRATION RISK ASSESSMENT TESTS
# =============================================================================


# Verify the seeded dataset produces meaningful risk assessments.
def test_seed_demo_database_risk_distribution(
    demo_engine: Engine,
) -> None:
    """
    Verify that the seeded demonstration dataset produces
    risk assessments across all four supported classifications.

    Confirm that unassessed assets remain represented in the
    inventory and that maximum-risk findings are generated.
    """
    seed_demo_database(demo_engine)

    risk_counts: Counter[str] = Counter()
    unassessed_hostnames: set[str] = set()
    risk_scores: list[int] = []

    with Session(demo_engine) as session:
        assets: list[AssetRecord] = list(session.scalars(select(AssetRecord)).all())

        assert len(assets) == 15

        for asset in assets:
            report = generate_asset_risk_report_from_record(asset)

            if not report.assessments:
                unassessed_hostnames.add(asset.hostname)

            for assessment in report.assessments:
                risk_counts[assessment.risk_level] += 1
                risk_scores.append(assessment.risk_score)

    assert sum(risk_counts.values()) == 25

    assert risk_counts == {
        "critical": 5,
        "high": 13,
        "medium": 1,
        "low": 6,
    }

    assert unassessed_hostnames == {
        "DC-02",
        "WS-IT-01",
    }

    assert max(risk_scores) == 16
    assert min(risk_scores) == 1


# =============================================================================
# DEMONSTRATION RESULT IMMUTABILITY TESTS
# =============================================================================


# Verify completed seed statistics cannot be modified.
def test_demo_seed_result_is_immutable() -> None:
    """
    Verify that demonstration insertion statistics are immutable
    and that the combined insertion count is calculated correctly.
    """
    result: DemoSeedResult = DemoSeedResult(
        assets_created=15,
        vulnerabilities_created=12,
        associations_created=25,
    )

    assert result.total_created == 52

    with pytest.raises(FrozenInstanceError):
        result.assets_created = 100  # type: ignore[misc]
