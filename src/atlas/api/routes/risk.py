"""
Provide HTTP endpoints for cybersecurity risk analysis.

Responsibilities:
    - Retrieve asset-level risk assessments.
    - Expose inventory-wide risk summaries.
    - Provide prioritized asset risk rankings.
    - Integrate persistent inventory data with the ATLAS risk engine.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from atlas.api.dependencies import get_db_session
from atlas.api.parameters import HostnamePath
from atlas.api.risk_adapter import generate_asset_risk_report_from_record
from atlas.database import AssetRecord
from atlas.repositories import AssetRepository
from atlas.risk import (
    AssetRiskReport,
    rank_assets_by_risk,
    summarize_inventory_risk,
)

# =============================================================================
# RISK ROUTER CONFIGURATION
# =============================================================================


# Group risk-related HTTP endpoints under the /risk URL prefix.
router = APIRouter(
    prefix="/risk",
    tags=["Risk"],
)


# Define a reusable type annotation for injected database sessions.
DatabaseSession = Annotated[
    Session,
    Depends(get_db_session),
]


# =============================================================================
# INTERNAL RISK REPORT HELPERS
# =============================================================================


# Generate risk reports for all registered assets in persistent storage.
def _generate_inventory_risk_reports(
    session: Session,
) -> list[AssetRiskReport]:
    """
    Generate cybersecurity risk reports for the entire asset inventory.

    Retrieve all registered assets and their associated vulnerabilities
    from persistent storage, then generate an individual risk report
    for each asset using the risk adapter.

    Args:
        session: Active SQLAlchemy database session.

    Returns:
        list[AssetRiskReport]: Generated risk reports for all
            registered assets, including assets without associated
            vulnerabilities.
    """
    # Initialize the asset repository.
    repository: AssetRepository = AssetRepository(session=session)

    # Retrieve all assets with their associated vulnerabilities.
    assets_with_vulnerabilities: list[AssetRecord] = (
        repository.get_all_assets_with_vulnerabilities()
    )

    # Initialize the risk report collection.
    reports: list[AssetRiskReport] = []

    # Generate and collect individual asset risk reports.
    for record in assets_with_vulnerabilities:
        report: AssetRiskReport = generate_asset_risk_report_from_record(
            record=record,
        )

        reports.append(report)

    # Return the completed inventory risk reports.
    return reports


# =============================================================================
# ASSET RISK REPORT ENDPOINTS
# =============================================================================


# Generate a cybersecurity risk report for an individual asset.
@router.get(
    "/assets/{hostname}",
    response_model=AssetRiskReport,
)
def get_asset_risk_report(
    hostname: HostnamePath,
    session: DatabaseSession,
) -> AssetRiskReport:
    """
    Generate a risk report for an existing asset.

    Retrieve the asset and its associated vulnerabilities from
    persistent storage and evaluate their cybersecurity risk
    using the ATLAS risk engine.

    Args:
        hostname: Hostname of the asset to assess.
        session: Injected SQLAlchemy database session.

    Returns:
        AssetRiskReport: Risk assessments and summary statistics
            for the requested asset.

    Raises:
        HTTPException: HTTP 404 when the asset does not exist.
    """
    repository: AssetRepository = AssetRepository(session)
    asset_record = repository.get_asset_with_vulnerabilities(
        hostname,
    )

    if asset_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{hostname}' does not exist.",
        )

    return generate_asset_risk_report_from_record(
        record=asset_record,
    )


# =============================================================================
# INVENTORY-WIDE RISK REPORT ENDPOINTS
# =============================================================================


# Generate cybersecurity risk reports for the entire asset inventory.
@router.get(
    "/assets",
    response_model=list[AssetRiskReport],
)
def get_inventory_risk_reports(
    session: DatabaseSession,
) -> list[AssetRiskReport]:
    """
    Generate cybersecurity risk reports for all registered assets.

    Retrieve the complete asset inventory with associated
    vulnerabilities and generate an individual risk report
    for each asset using the ATLAS risk engine.

    Args:
        session: Injected SQLAlchemy database session.

    Returns:
        list[AssetRiskReport]: Risk reports for all registered
            assets, including assets without vulnerabilities.
            An empty list is returned when no assets exist.
    """
    # Generate the inventory-wide risk reports.
    reports: list[AssetRiskReport] = _generate_inventory_risk_reports(
        session=session,
    )

    # Return the completed inventory risk reports.
    return reports


# =============================================================================
# INVENTORY RISK SUMMARY ENDPOINTS
# =============================================================================


# Generate aggregated cybersecurity risk statistics for the asset inventory.
@router.get(
    "/summary",
    response_model=dict[str, int],
)
def get_inventory_risk_summary(
    session: DatabaseSession,
) -> dict[str, int]:
    """
    Generate an aggregated cybersecurity risk summary.

    Evaluate all registered assets and their associated
    vulnerabilities, then aggregate the resulting risk
    reports into inventory-wide statistics.

    Args:
        session: Injected SQLAlchemy database session.

    Returns:
        dict[str, int]: Total asset count, total risk assessments,
            and combined counts for each risk classification.
    """
    # Generate the inventory-wide risk reports.
    reports: list[AssetRiskReport] = _generate_inventory_risk_reports(
        session=session,
    )

    # Aggregate the inventory risk statistics.
    statistics: dict[str, int] = summarize_inventory_risk(
        reports=reports,
    )

    # Return the completed risk summary.
    return statistics


# =============================================================================
# ASSET RISK RANKING ENDPOINTS
# =============================================================================


# Rank registered assets according to their highest individual risk score.
@router.get(
    "/rankings",
    response_model=list[AssetRiskReport],
)
def get_asset_risk_rankings(
    session: DatabaseSession,
) -> list[AssetRiskReport]:
    """
    Generate prioritized cybersecurity risk rankings for registered assets.

    Retrieve inventory-wide risk reports and rank assets from
    highest to lowest according to their highest individual
    vulnerability risk score.

    Assets without associated vulnerabilities receive a
    ranking score of zero.

    Args:
        session: Injected SQLAlchemy database session.

    Returns:
        list[AssetRiskReport]: Asset risk reports ordered from
            highest to lowest risk. An empty list is returned
            when no assets exist.
    """
    # Generate the inventory-wide risk reports.
    reports: list[AssetRiskReport] = _generate_inventory_risk_reports(session=session)

    # Rank the assets according to their highest individual risk score.
    ranked_reports: list[AssetRiskReport] = rank_assets_by_risk(reports=reports)

    # Return the prioritized asset risk reports.
    return ranked_reports
