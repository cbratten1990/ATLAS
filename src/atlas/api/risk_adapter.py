"""
Convert ATLAS database records into risk-engine domain models.

Provide conversion utilities that allow the FastAPI application
to reuse existing cybersecurity risk-assessment functionality.
"""

from ipaddress import ip_address
from typing import Literal

from atlas.assets import Asset
from atlas.database import AssetRecord
from atlas.risk import (
    AssetRiskReport,
    RiskAssessment,
    create_risk_assessment,
    prioritize_risk_assessments,
    summarize_risk_assessments,
)

# =============================================================================
# ASSET DOMAIN CONVERSION
# =============================================================================


# Convert a persistent database asset into a validated risk-engine asset.
def asset_record_to_domain(record: AssetRecord) -> Asset:
    """
    Convert a SQLAlchemy AssetRecord into an ATLAS Asset model.

    Extract the asset hostname, IP address, and criticality
    from the database record.

    Normalize the database criticality classification to lowercase
    so it matches the risk engine's domain validation rules.

    Return a validated Asset instance suitable for risk assessment.
    """

    # Normalize the database criticality classification.
    normalized_criticality = record.criticality.lower()

    # Define the supported risk-engine criticality classifications.
    criticality: Literal["low", "medium", "high", "critical"]

    # Validate the classification and assign its literal value.
    if normalized_criticality == "low":
        criticality = "low"
    elif normalized_criticality == "medium":
        criticality = "medium"
    elif normalized_criticality == "high":
        criticality = "high"
    elif normalized_criticality == "critical":
        criticality = "critical"
    else:
        raise ValueError(f"Invalid asset criticality: {normalized_criticality}")

    # Construct the validated risk-engine asset.
    asset = Asset(
        hostname=record.hostname,
        ip_address=ip_address(record.ip_address),
        criticality=criticality,
    )

    return asset


# =============================================================================
# ASSET RISK REPORT GENERATION
# =============================================================================


# Generate a complete risk report from a persistent database asset.
def generate_asset_risk_report_from_record(
    record: AssetRecord,
) -> AssetRiskReport:
    """
    Generate a complete risk report from a SQLAlchemy AssetRecord.

    Calculate individual risk assessments for the asset's associated
    vulnerabilities, prioritize assessments by risk score, and
    summarize the resulting risk classifications.

    Args:
        record: Persistent asset record with its associated
            vulnerability relationships loaded.

    Returns:
        AssetRiskReport: Complete asset risk report containing
            prioritized assessments and summarized risk statistics.
    """
    # Initialize the risk assessment collection.
    assessments: list[RiskAssessment] = []

    # Generate a risk assessment for each associated vulnerability.
    for vulnerability in record.vulnerabilities:
        assessment: RiskAssessment = create_risk_assessment(
            hostname=record.hostname,
            cve_id=vulnerability.cve_id,
            criticality=record.criticality.lower(),
            severity=vulnerability.severity.lower(),
        )
        assessments.append(assessment)

    # Prioritize the generated risk assessments.
    prioritized_assessments = prioritize_risk_assessments(assessments)

    # Summarize the prioritized risk assessments.
    summarized_assessments = summarize_risk_assessments(prioritized_assessments)

    # Construct and return the complete asset risk report.
    return AssetRiskReport(
        hostname=record.hostname,
        summary=summarized_assessments,
        assessments=prioritized_assessments,
    )
