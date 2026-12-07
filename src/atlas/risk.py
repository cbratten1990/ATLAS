"""
Risk assessment components for the ATLAS platform.

Define structures and operations used to evaluate security
risk by combining organizational asset criticality with
the severity of associated vulnerabilities.
"""

from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from atlas.assets import AssetInventory
from atlas.vulnerabilities import Vulnerability, VulnerabilityRegistry


class RiskAssessment(BaseModel):
    """
    Represent a calculated cybersecurity risk assessment.

    Store the affected asset, associated vulnerability,
    numerical risk score, and resulting risk classification.
    """

    hostname: str
    cve_id: str
    risk_score: int
    risk_level: Literal["low", "medium", "high", "critical"]


class AssetRiskReport(BaseModel):
    """
    Represent a complete cybersecurity risk report for an asset.

    Store the asset hostname, summarized vulnerability counts,
    and prioritized risk assessments in a validated data model.
    """

    hostname: str
    summary: dict[str, int]
    assessments: list[RiskAssessment]


def get_risk_weight(level: str) -> int:
    """
    Convert a security classification into its numerical weight.

    Map low, medium, high, and critical classifications
    to integer weights from 1 through 4.
    """
    weights = {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    return weights[level]


def calculate_risk_score(
    criticality: str,
    severity: str,
) -> int:
    """
    Calculate a numerical cybersecurity risk score.

    Convert asset criticality and vulnerability severity
    into numerical weights and multiply them to determine
    the resulting risk score.
    """
    criticality_weight = get_risk_weight(criticality)
    severity_weight = get_risk_weight(severity)

    return criticality_weight * severity_weight


# Classify a validated numerical score into a supported risk level.
def classify_risk_score(
    score: int,
) -> Literal["low", "medium", "high", "critical"]:
    """
    Classify a numerical cybersecurity risk score.

    Validate that the score is an integer between 1 and 16,
    then classify it using the ATLAS risk assessment thresholds.

    Raises:
        TypeError: If score is not an integer or is a boolean.
        ValueError: If score is outside the supported range.
    """
    # Reject unsupported types, including boolean values.
    if type(score) is not int:
        raise TypeError(
            f"Risk score must be an integer; received "
            f"{type(score).__name__} ({score!r})."
        )

    # Reject scores outside the supported risk-score range.
    if not 1 <= score <= 16:
        raise ValueError(
            f"Risk score must be between 1 and 16 (inclusive); received {score}."
        )

    if 1 <= score <= 3:
        return "low"
    elif 4 <= score <= 5:
        return "medium"
    elif 6 <= score <= 9:
        return "high"
    else:
        return "critical"


def create_risk_assessment(
    hostname: str,
    cve_id: str,
    criticality: str,
    severity: str,
) -> RiskAssessment:
    """
    Create a cybersecurity risk assessment for an asset vulnerability.

    Calculate a numerical risk score using asset criticality
    and vulnerability severity, determine the resulting
    risk classification, and return a RiskAssessment object.
    """
    risk_score = calculate_risk_score(criticality, severity)
    risk_level = classify_risk_score(risk_score)

    return RiskAssessment(
        hostname=hostname,
        cve_id=cve_id,
        risk_score=risk_score,
        risk_level=risk_level,
    )


def get_asset_criticality(
    inventory: AssetInventory,
    hostname: str,
) -> str:
    """
    Retrieve an asset's criticality classification from the inventory.

    Look up an organizational asset by hostname and return
    its stored criticality level for use in risk assessment.
    """
    asset_by_hostname = inventory.get_asset(hostname)

    return asset_by_hostname.criticality


def get_vulnerability_severity(
    vulnerabilities: dict[str, Vulnerability],
    cve_id: str,
) -> str:
    """
    Retrieve a vulnerability's severity classification by CVE identifier.

    Look up a vulnerability in a dictionary keyed by CVE identifier
    and return its stored severity classification for risk assessment.
    """
    vulnerability = vulnerabilities[cve_id]

    return vulnerability.severity


def assess_registered_vulnerability(
    inventory: AssetInventory,
    vulnerabilities: dict[str, Vulnerability],
    registry: VulnerabilityRegistry,
    hostname: str,
    cve_id: str,
) -> RiskAssessment:
    """
    Generate a risk assessment for a registered asset vulnerability.

    Verify that the vulnerability is associated with the specified
    asset, retrieve their security classifications, and create
    a complete cybersecurity risk assessment.
    """
    if not is_vulnerability_registered(
        registry=registry,
        hostname=hostname,
        cve_id=cve_id,
    ):
        raise ValueError(
            f"Vulnerability '{cve_id}' is not registered to asset '{hostname}'"
        )
    asset_criticality = get_asset_criticality(
        inventory=inventory,
        hostname=hostname,
    )

    vulnerability_severity = get_vulnerability_severity(
        vulnerabilities=vulnerabilities,
        cve_id=cve_id,
    )

    return create_risk_assessment(
        hostname=hostname,
        cve_id=cve_id,
        criticality=asset_criticality,
        severity=vulnerability_severity,
    )


def is_vulnerability_registered(
    registry: VulnerabilityRegistry,
    hostname: str,
    cve_id: str,
) -> bool:
    """
    Determine whether a vulnerability is associated with an asset.

    Retrieve the CVE identifiers registered against the specified
    hostname and check whether the requested vulnerability is present.
    """
    asset_vulnerabilities = registry.get_vulnerabilities_for_asset(
        hostname=hostname,
    )

    return cve_id in asset_vulnerabilities


def assess_asset_vulnerabilities(
    inventory: AssetInventory,
    vulnerabilities: dict[str, Vulnerability],
    registry: VulnerabilityRegistry,
    hostname: str,
) -> list[RiskAssessment]:
    """
    Assess all registered vulnerabilities associated with an asset.

    Retrieve the CVE identifiers linked to the specified hostname,
    generate an individual risk assessment for each vulnerability,
    and return the completed assessments as a list.
    """
    # Verify that the requested asset exists before assessing vulnerabilities.
    try:
        inventory.get_asset(hostname)
    except KeyError as exc:
        raise ValueError(
            f"Asset '{hostname}' does not exist in the inventory."
        ) from exc

    asset_cves = registry.get_vulnerabilities_for_asset(hostname)
    assessments = []

    for cve_id in asset_cves:
        risk_assessment = assess_registered_vulnerability(
            inventory=inventory,
            vulnerabilities=vulnerabilities,
            registry=registry,
            hostname=hostname,
            cve_id=cve_id,
        )
        assessments.append(risk_assessment)

    return assessments


def prioritize_risk_assessments(
    assessments: list[RiskAssessment],
) -> list[RiskAssessment]:
    """
    Prioritize cybersecurity risk assessments by numerical risk score.

    Sort the provided RiskAssessment objects in descending order
    of risk_score, placing the highest-risk vulnerabilities first.

    Return a new sorted list without modifying the original
    collection of risk assessments.
    """
    return sorted(
        assessments, key=lambda assessment: assessment.risk_score, reverse=True
    )


def summarize_risk_assessments(
    assessments: list[RiskAssessment],
) -> dict[str, int]:
    """
    Summarize cybersecurity risk assessments by risk classification.

    Count the total number of assessments and the number assigned
    to each risk level: low, medium, high, and critical.

    Return a dictionary containing the total assessment count
    and individual counts for all four risk classifications.
    """
    summary = {
        "total_assessments": len(assessments),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for assessment in assessments:
        level = assessment.risk_level
        summary[level] += 1

    return summary


def generate_asset_risk_report(
    inventory: AssetInventory,
    vulnerabilities: dict[str, Vulnerability],
    registry: VulnerabilityRegistry,
    hostname: str,
) -> AssetRiskReport:
    """
    Generate a comprehensive cybersecurity risk report for an asset.

    Assess all vulnerabilities registered to the specified asset,
    prioritize the resulting assessments by numerical risk score,
    and summarize the findings by risk classification.

    Return a dictionary containing the asset hostname, risk
    summary, and prioritized vulnerability assessments.
    """
    assessments = assess_asset_vulnerabilities(
        inventory=inventory,
        vulnerabilities=vulnerabilities,
        registry=registry,
        hostname=hostname,
    )
    prioritized = prioritize_risk_assessments(assessments)
    summary = summarize_risk_assessments(prioritized)

    return AssetRiskReport(
        hostname=hostname,
        summary=summary,
        assessments=prioritized,
    )


def save_asset_risk_report(
    report: AssetRiskReport,
    file_path: str | Path,
) -> None:
    """
    Save a validated asset risk report to a JSON file.

    Serialize the AssetRiskReport into formatted JSON and write
    the resulting text to the specified filesystem path.

    Overwrite the destination file if it already exists.
    """
    path = Path(file_path)
    json_data = report.model_dump_json(indent=2)
    path.write_text(json_data, encoding="utf-8")


def load_asset_risk_report(
    file_path: str | Path,
) -> AssetRiskReport:
    """
    Load a previously saved asset risk report from a JSON file.

    Read the JSON data from the specified filesystem path,
    validate its contents using the AssetRiskReport model,
    and return the reconstructed report object.
    """
    path = Path(file_path)
    report_json = path.read_text(encoding="utf-8")
    restored_report = AssetRiskReport.model_validate_json(report_json)

    return restored_report


def generate_inventory_risk_reports(
    inventory: AssetInventory,
    vulnerabilities: dict[str, Vulnerability],
    registry: VulnerabilityRegistry,
) -> list[AssetRiskReport]:
    """
    Generate cybersecurity risk reports for every asset in the inventory.

    Iterate through all registered assets, generate an individual
    risk report for each hostname, and return the complete
    collection of AssetRiskReport objects.
    """
    reports = []

    for hostname in inventory.assets:
        report = generate_asset_risk_report(
            inventory=inventory,
            vulnerabilities=vulnerabilities,
            registry=registry,
            hostname=hostname,
        )
        reports.append(report)

    return reports


def summarize_inventory_risk(
    reports: list[AssetRiskReport],
) -> dict[str, int]:
    """
    Summarize cybersecurity risk across an entire asset inventory.

    Aggregate the assessment counts and risk classifications
    from individual AssetRiskReport summaries.

    Return the total number of assets, total assessments,
    and combined counts for each risk classification.
    """
    summary = {
        "total_assets": len(reports),
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for report in reports:
        summary["total_assessments"] += report.summary["total_assessments"]
        summary["critical"] += report.summary["critical"]
        summary["high"] += report.summary["high"]
        summary["medium"] += report.summary["medium"]
        summary["low"] += report.summary["low"]

    return summary


def rank_assets_by_risk(
    reports: list[AssetRiskReport],
) -> list[AssetRiskReport]:
    """
    Rank assets by their highest individual vulnerability risk score.

    Return a new list of asset reports sorted from highest to
    lowest risk, without modifying the original report list.

    Assets without assessments receive a ranking score of zero.
    """
    return sorted(
        reports,
        key=lambda report: max(
            (assessment.risk_score for assessment in report.assessments),
            default=0,
        ),
        reverse=True,
    )


def calculate_total_asset_risk(
    report: AssetRiskReport,
) -> int:
    """
    Calculate the cumulative risk score for an individual asset.

    Add together the risk scores of every assessment in the
    asset's report and return the resulting total.

    Return zero when the asset has no risk assessments.
    """
    return sum(assessment.risk_score for assessment in report.assessments)


def rank_assets_by_total_risk(
    reports: list[AssetRiskReport],
) -> list[AssetRiskReport]:
    """
    Rank assets by their cumulative vulnerability risk scores.

    Calculate the total risk score for each asset and return
    a new list of reports sorted from highest to lowest total risk.

    Preserve the original list without modification.
    """
    return sorted(
        reports,
        key=calculate_total_asset_risk,
        reverse=True,
    )
