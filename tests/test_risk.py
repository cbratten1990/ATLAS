
"""
Unit tests for the ATLAS risk assessment components.

Verify risk classification weights, assessment model validation,
and risk score calculations to ensure accurate and consistent
cybersecurity risk evaluation across organizational assets.
"""

import pytest
from pydantic import ValidationError

from atlas.assets import Asset, AssetInventory
from atlas.risk import (
    AssetRiskReport,
    RiskAssessment,
    assess_asset_vulnerabilities,
    assess_registered_vulnerability,
    calculate_risk_score,
    calculate_total_asset_risk,
    classify_risk_score,
    create_risk_assessment,
    generate_asset_risk_report,
    generate_inventory_risk_reports,
    get_asset_criticality,
    get_risk_weight,
    get_vulnerability_severity,
    is_vulnerability_registered,
    load_asset_risk_report,
    prioritize_risk_assessments,
    rank_assets_by_risk,
    rank_assets_by_total_risk,
    save_asset_risk_report,
    summarize_inventory_risk,
    summarize_risk_assessments,
)
from atlas.vulnerabilities import (
    AssetVulnerability,
    Vulnerability,
    VulnerabilityRegistry,
)

# =============================================================================
# PYTEST FIXTURES
# =============================================================================


@pytest.fixture
def populated_inventory() -> AssetInventory:
    """
    Provide a fresh asset inventory containing a critical web server.

    Create an AssetInventory, register WEB-SERVER-01 with its
    IP address and criticality, and return the populated inventory.
    """
    inventory = AssetInventory()
    inventory.add_asset(
        asset=Asset(
            hostname="WEB-SERVER-01",
            ip_address="192.168.1.10",
            criticality="critical",
        )
    )

    return inventory


@pytest.fixture
def sample_vulnerabilities() -> dict[str, Vulnerability]:
    """
    Provide three sample vulnerabilities for cybersecurity risk testing.

    Create vulnerability records with high, medium, and low
    severity classifications, keyed by their CVE identifiers.
    """
    remote_code_vulnerability = Vulnerability(
        cve_id="CVE-2025-12345",
        description="Remote code execution vulnerability",
        severity="high",
    )
    privilege_escalation_vulnerability = Vulnerability(
        cve_id="CVE-2025-67890",
        description="Privilege escalation vulnerability",
        severity="medium",
    )
    information_disclosure_vulnerability = Vulnerability(
        cve_id="CVE-2025-11111",
        description="Information disclosure vulnerability",
        severity="low",
    )

    return {
        remote_code_vulnerability.cve_id: remote_code_vulnerability,
        privilege_escalation_vulnerability.cve_id: privilege_escalation_vulnerability,
        information_disclosure_vulnerability.cve_id: information_disclosure_vulnerability,
    }


@pytest.fixture
def populated_registry() -> VulnerabilityRegistry:
    """
    Provide a vulnerability registry with three registered associations.

    Associate WEB-SERVER-01 with three distinct CVE identifiers
    and return the populated registry for risk assessment tests.
    """
    registry = VulnerabilityRegistry()
    cve_ids = [
        "CVE-2025-12345",
        "CVE-2025-67890",
        "CVE-2025-11111",
    ]

    for cve_id in cve_ids:
        registry.register_association(
            association=AssetVulnerability(
                hostname="WEB-SERVER-01",
                cve_id=cve_id,
            )
        )

    return registry


@pytest.fixture
def multi_asset_inventory() -> AssetInventory:
    """
    Provide an inventory containing three assets with different
    criticality levels for inventory-wide risk analysis.
    """
    inventory = AssetInventory()

    inventory.add_asset(
        Asset(
            hostname="WEB-SERVER-01",
            ip_address="192.168.1.10",
            criticality="critical",
        )
    )

    inventory.add_asset(
        Asset(
            hostname="DB-SERVER-01",
            ip_address="192.168.1.20",
            criticality="high",
        )
    )

    inventory.add_asset(
        Asset(
            hostname="WORKSTATION-01",
            ip_address="192.168.1.30",
            criticality="low",
        )
    )

    return inventory


# =============================================================================
# FIXTURE TESTS
# =============================================================================


def test_populated_inventory_fixture(populated_inventory):
    """
    Verify that the populated inventory fixture provides a valid asset.

    Confirm that the expected web server exists with the
    correct IP address and criticality classification.
    """
    asset = populated_inventory.get_asset("WEB-SERVER-01")

    assert asset.hostname == "WEB-SERVER-01"
    assert str(asset.ip_address) == "192.168.1.10"
    assert asset.criticality == "critical"


def test_sample_vulnerabilities_fixture(sample_vulnerabilities):
    """
    Verify that the sample vulnerability fixture provides valid records.

    Confirm that three vulnerabilities are available and
    their CVE identifiers and severity levels are correct.
    """
    # Verify that the fixture contains exactly three vulnerabilities.
    assert len(sample_vulnerabilities) == 3

    # Define the expected severity for each CVE identifier.
    expected_severities = {
        "CVE-2025-12345": "high",
        "CVE-2025-67890": "medium",
        "CVE-2025-11111": "low",
    }

    # Verify that every expected CVE exists and contains valid data.
    for cve_id, expected_severity in expected_severities.items():
        assert cve_id in sample_vulnerabilities

        vulnerability = sample_vulnerabilities[cve_id]

        assert vulnerability.cve_id == cve_id
        assert vulnerability.severity == expected_severity


def test_populated_registry_fixture(populated_registry):
    """
    Verify that the populated registry contains three CVE associations.

    Confirm that WEB-SERVER-01 is associated with exactly
    the expected vulnerability identifiers.
    """
    expected_cves = {
        "CVE-2025-12345",
        "CVE-2025-67890",
        "CVE-2025-11111",
    }

    assert (
        populated_registry.get_vulnerabilities_for_asset("WEB-SERVER-01")
        == expected_cves
    )


# =============================================================================
# TESTING RISK WEIGHT CONVERSION
# =============================================================================


@pytest.mark.parametrize(
    "level, expected_weight",
    [
        ("low", 1),
        ("medium", 2),
        ("high", 3),
        ("critical", 4),
    ],
)
def test_get_risk_weight(level, expected_weight):
    """
    Verify that ATLAS assigns correct numerical weights to risk classifications.

    Confirm that each supported classification level maps to its
    expected integer weight, ensuring consistent risk scoring.
    """
    weight = get_risk_weight(level)

    assert weight == expected_weight


# =============================================================================
# TESTING NUMERICAL RISK SCORE CALCULATION
# =============================================================================


@pytest.mark.parametrize(
    "criticality, severity, expected_score",
    [
        ("critical", "high", 12),
        ("high", "high", 9),
        ("medium", "critical", 8),
        ("low", "low", 1),
    ],
)
def test_calculate_risk_score(criticality, severity, expected_score):
    """
    Verify that ATLAS calculates numerical risk scores correctly.

    Confirm that asset criticality and vulnerability severity
    weights are multiplied to produce the expected risk score
    across different classification combinations.
    """
    score = calculate_risk_score(criticality, severity)

    assert score == expected_score


# =============================================================================
# TESTING RISK SCORE CLASSIFICATION
# =============================================================================


@pytest.mark.parametrize(
    "score, expected_level",
    [
        (1, "low"),
        (3, "low"),
        (4, "medium"),
        (5, "medium"),
        (6, "high"),
        (9, "high"),
        (10, "critical"),
        (16, "critical"),
    ],
)
def test_classify_risk_score(score, expected_level):
    """
    Verify that ATLAS correctly classifies numerical risk scores.

    Confirm that risk scores map to the appropriate risk levels,
    including values at classification boundaries.
    """
    classification_level = classify_risk_score(score)

    assert classification_level == expected_level


# Verify that risk classification rejects scores outside the supported range.
@pytest.mark.parametrize("score", [-10, -1, 0, 17, 20, 100])
def test_classify_risk_score_rejects_out_of_range_values(score: int) -> None:
    """
    Verify that risk classification rejects scores outside the valid range.

    Test negative, zero, and excessive risk scores to confirm
    that each invalid value raises ValueError.
    """
    with pytest.raises(
        ValueError,
        match="between 1 and 16",
    ):
        classify_risk_score(score)


# Verify that risk classification rejects unsupported input types.
@pytest.mark.parametrize(
    "score",
    ["10", 5.5, True, False, None, [], {}],
)
def test_classify_risk_score_rejects_invalid_types(score: object) -> None:
    """
    Verify that risk classification accepts only integer inputs.

    Test strings, floating-point values, booleans, None,
    lists, and dictionaries to confirm that unsupported
    types raise TypeError.
    """
    with pytest.raises(
        TypeError,
        match="Risk score must be an integer",
    ):
        classify_risk_score(score)


# Verify that valid risk scores are classified correctly at every boundary.
@pytest.mark.parametrize(
    "score, expected_classification",
    [
        (1, "low"),
        (3, "low"),
        (4, "medium"),
        (5, "medium"),
        (6, "high"),
        (9, "high"),
        (10, "critical"),
        (16, "critical"),
    ],
)
def test_classify_risk_score_boundaries(
    score: int,
    expected_classification: str,
) -> None:
    """
    Verify that valid risk scores map to the correct classifications.

    Test the lower and upper boundaries of each classification
    to confirm that all supported risk-score thresholds
    remain accurate after input validation changes.
    """
    assert classify_risk_score(score) == expected_classification


# =============================================================================
# TESTING RISK ASSESSMENT CREATION
# =============================================================================


def test_create_risk_assessment():
    """
    Verify that ATLAS creates a complete cybersecurity risk assessment.

    Confirm that the resulting RiskAssessment object contains
    the correct asset hostname, vulnerability identifier,
    calculated risk score, and risk classification.
    """
    assessment = create_risk_assessment(
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
        criticality="critical",
        severity="high",
    )

    assert isinstance(assessment, RiskAssessment)
    assert assessment.hostname == "WEB-SERVER-01"
    assert assessment.cve_id == "CVE-2025-12345"
    assert assessment.risk_score == 12
    assert assessment.risk_level == "critical"


@pytest.mark.parametrize(
    "criticality, severity, expected_score, expected_level",
    [
        ("low", "low", 1, "low"),
        ("medium", "medium", 4, "medium"),
        ("high", "high", 9, "high"),
        ("critical", "critical", 16, "critical"),
    ],
)
def test_create_risk_assessment_multiple_risk_levels(
    criticality,
    severity,
    expected_score,
    expected_level,
):
    """
    Verify that ATLAS creates assessments across different risk levels.

    Confirm that varying asset criticality and vulnerability
    severity produce the expected numerical risk scores
    and corresponding risk classifications.
    """
    assessment = create_risk_assessment(
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
        criticality=criticality,
        severity=severity,
    )

    assert assessment.risk_score == expected_score
    assert assessment.risk_level == expected_level


@pytest.mark.parametrize(
    "criticality, severity",
    [
        ("extreme", "high"),
        ("critical", "extreme"),
    ],
)
def test_create_risk_assessment_invalid_classifications(
    criticality,
    severity,
):
    """
    Verify that ATLAS rejects unsupported risk classifications.

    Confirm that invalid asset criticality or vulnerability
    severity values raise a KeyError instead of producing
    an incorrect risk assessment.
    """
    with pytest.raises(KeyError):
        create_risk_assessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
            criticality=criticality,
            severity=severity,
        )


# =============================================================================
# TESTING ASSET CRITICALITY RETRIEVAL
# =============================================================================


def test_get_asset_criticality(populated_inventory):
    """
    Verify that ATLAS retrieves an asset's criticality from the inventory.

    Confirm that looking up a registered asset by hostname
    returns its stored criticality classification.
    """
    assert get_asset_criticality(populated_inventory, "WEB-SERVER-01") == "critical"


def test_get_asset_criticality_missing_hostname():
    """
    Verify that ATLAS rejects criticality lookups for unknown assets.

    Confirm that requesting an unregistered hostname
    raises a KeyError instead of returning an invalid
    criticality classification.
    """
    inventory = AssetInventory()

    with pytest.raises(KeyError):
        get_asset_criticality(inventory, "UNKNOWN-SERVER")


# =============================================================================
# TESTING VULNERABILITY SEVERITY RETRIEVAL
# =============================================================================


def test_get_vulnerability_severity(sample_vulnerabilities):
    """
    Verify that ATLAS retrieves vulnerability severity by CVE identifier.

    Confirm that looking up a registered vulnerability
    returns its stored severity classification.
    """
    actual_severity = get_vulnerability_severity(
        vulnerabilities=sample_vulnerabilities,
        cve_id="CVE-2025-12345",
    )

    assert actual_severity == "high"


def test_get_vulnerability_severity_missing_cve():
    """
    Verify that ATLAS rejects severity lookups for unknown vulnerabilities.

    Confirm that requesting an unregistered CVE identifier
    raises a KeyError instead of returning an invalid
    severity classification.
    """
    vulnerabilities = {}

    with pytest.raises(KeyError):
        get_vulnerability_severity(
            vulnerabilities=vulnerabilities,
            cve_id="CVE-2025-99999",
        )


# =============================================================================
# TESTING INTEGRATED RISK ASSESSMENT
# =============================================================================


def test_assess_registered_vulnerability(
    populated_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that ATLAS generates risk assessments from stored data.

    Confirm that asset criticality and vulnerability severity
    are retrieved correctly and combined into a complete
    RiskAssessment with the expected score and classification.
    """
    risk_assessment = assess_registered_vulnerability(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
    )

    assert risk_assessment.hostname == "WEB-SERVER-01"
    assert risk_assessment.cve_id == "CVE-2025-12345"
    assert risk_assessment.risk_score == 12
    assert risk_assessment.risk_level == "critical"


def test_assess_registered_vulnerability_unregistered_association(
    populated_inventory,
    sample_vulnerabilities,
):
    """
    Verify that ATLAS rejects unregistered asset-vulnerability pairs.

    Confirm that risk assessment raises a ValueError when
    the requested CVE is not associated with the specified
    asset in the vulnerability registry.
    """
    # Keep the registry empty to exercise the unregistered-association path.
    registry = VulnerabilityRegistry()

    with pytest.raises(ValueError):
        assess_registered_vulnerability(
            inventory=populated_inventory,
            vulnerabilities=sample_vulnerabilities,
            registry=registry,
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
        )


def test_assess_registered_vulnerability_missing_asset(
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that ATLAS rejects assessments for missing inventory assets.

    Confirm that a registered asset-vulnerability association
    raises a KeyError when the referenced hostname does not
    exist in the organizational asset inventory.
    """
    # Deliberately keep inventory empty to test the missing-asset path.
    inventory = AssetInventory()

    with pytest.raises(KeyError):
        assess_registered_vulnerability(
            inventory=inventory,
            vulnerabilities=sample_vulnerabilities,
            registry=populated_registry,
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
        )


def test_assess_registered_vulnerability_missing_cve(
    populated_inventory,
    populated_registry,
):
    """
    Verify that ATLAS rejects assessments for missing vulnerability records.

    Confirm that an existing asset and registered association
    raise a KeyError when the referenced CVE identifier
    is absent from the vulnerability collection.
    """
    # Deliberately keep vulnerabilities empty to test the missing-CVE path.
    vulnerabilities = {}

    with pytest.raises(KeyError):
        assess_registered_vulnerability(
            inventory=populated_inventory,
            vulnerabilities=vulnerabilities,
            registry=populated_registry,
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
        )


# =============================================================================
# TESTING ASSET-VULNERABILITY ASSOCIATION VERIFICATION
# =============================================================================


def test_is_vulnerability_registered(populated_registry):
    """
    Verify that ATLAS recognizes a registered asset-vulnerability association.

    Confirm that a CVE identifier associated with a specific
    hostname is correctly identified by the risk assessment helper.
    """
    assert is_vulnerability_registered(
        registry=populated_registry,
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
    ) is True


def test_is_vulnerability_registered_wrong_asset(populated_registry):
    """
    Verify that ATLAS rejects vulnerability associations for unrelated assets.

    Confirm that a CVE registered against one hostname
    is not incorrectly reported as associated with another hostname.
    """
    assert is_vulnerability_registered(
        registry=populated_registry,
        hostname="DB-SERVER-01",
        cve_id="CVE-2025-12345",
    ) is False


# =============================================================================
# TESTING ASSET-WIDE VULNERABILITY ASSESSMENTS
# =============================================================================


def test_assess_asset_vulnerabilities_multiple_cves(
        populated_inventory, sample_vulnerabilities, populated_registry
):
    """
    Verify that ATLAS assesses multiple vulnerabilities for one asset.

    Confirm that every registered CVE produces a RiskAssessment
    containing the correct hostname, CVE identifier, numerical
    risk score, and resulting risk classification.
    """
    assessments = assess_asset_vulnerabilities(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
    )
    assert len(assessments) == 3

    assessments_by_cve = {
        assessment.cve_id: assessment
        for assessment in assessments
    }

    assert assessments_by_cve["CVE-2025-12345"].risk_score == 12
    assert assessments_by_cve["CVE-2025-12345"].risk_level == "critical"
    assert assessments_by_cve["CVE-2025-67890"].risk_score == 8
    assert assessments_by_cve["CVE-2025-67890"].risk_level == "high"
    assert assessments_by_cve["CVE-2025-11111"].risk_score == 4
    assert assessments_by_cve["CVE-2025-11111"].risk_level == "medium"

    assert set(assessments_by_cve) == {
    "CVE-2025-12345",
    "CVE-2025-67890",
    "CVE-2025-11111",
}

    for cve_id, assessment in assessments_by_cve.items():
        assert assessment.hostname == "WEB-SERVER-01"
        assert assessment.cve_id == cve_id
        assert isinstance(assessment, RiskAssessment)


def test_assess_asset_vulnerabilities_no_registered_cves(
    populated_inventory,
    sample_vulnerabilities,
):
    """
    Verify that ATLAS handles assets without registered vulnerabilities.

    Confirm that an asset with no vulnerability associations
    produces an empty list of risk assessments.
    """
    registry = VulnerabilityRegistry()
    assessments = assess_asset_vulnerabilities(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=registry,
        hostname="WEB-SERVER-01",
    )

    assert assessments == []


# =============================================================================
# TESTING RISK ASSESSMENT PRIORITIZATION
# =============================================================================


def test_prioritize_risk_assessments():
    """
    Verify that ATLAS prioritizes risk assessments by numerical risk score.

    Confirm that assessments are returned in descending numerical
    risk score order without modifying the original list.
    """
    # Create three risk assessments in an unsorted order.
    assessments = [
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
            risk_score=4,
            risk_level="medium",
        ),
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12385",
            risk_score=12,
            risk_level="critical",
        ),
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12348",
            risk_score=8,
            risk_level="high",
        ),
    ]

    # Prioritize assessments by numerical risk score.
    prioritized = prioritize_risk_assessments(assessments)

    # Extract the scores from the prioritized assessments.
    scores = [assessment.risk_score for assessment in prioritized]

    # Extract the scores from the original assessments.
    original_scores = [assessment.risk_score for assessment in assessments]

    # Verify that the highest-risk assessments appear first.
    assert scores == [12, 8, 4]

    # Verify that the original list remains unchanged.
    assert original_scores == [4, 12, 8]


def test_prioritize_risk_assessments_equal_scores():
    """
    Verify that ATLAS preserves relative order for equal risk scores.

    Confirm that assessments with identical numerical risk scores
    retain their original order while higher-risk assessments
    are prioritized first.
    """
    assessments = [
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
            risk_score=8,
            risk_level="high",
        ),
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12385",
            risk_score=12,
            risk_level="critical",
        ),
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12348",
            risk_score=8,
            risk_level="high",
        ),
    ]
    prioritized = prioritize_risk_assessments(assessments)
    cve_ids = [assessment.cve_id for assessment in prioritized]
    scores = [assessment.risk_score for assessment in prioritized]

    assert scores == [12, 8, 8]
    assert cve_ids == [
        "CVE-2025-12385",
        "CVE-2025-12345",
        "CVE-2025-12348",
    ]


# =============================================================================
# TESTING RISK ASSESSMENT SUMMARIES
# =============================================================================

def test_summarize_risk_assessments():
    """
    Verify that ATLAS correctly summarizes risk assessments by classification.

    Confirm that the summary reports the total number of assessments
    and accurately counts critical, high, medium, and low risk levels.
    """
    assessments = [
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-12345",
            risk_score=12,
            risk_level="critical",
        ),
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-67890",
            risk_score=8,
            risk_level="high",
        ),
        RiskAssessment(
            hostname="WEB-SERVER-01",
            cve_id="CVE-2025-11111",
            risk_score=4,
            risk_level="medium",
        ),
        RiskAssessment(
            hostname="DB-SERVER-01",
            cve_id="CVE-2025-22222",
            risk_score=9,
            risk_level="high",
        ),
    ]
    expected_summary = {
        "total_assessments": 4,
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 0,
    }
    summary = summarize_risk_assessments(assessments)

    assert summary == expected_summary


def test_summarize_risk_assessments_empty():
    """
    Verify that ATLAS handles an empty collection of risk assessments.

    Confirm that an empty list produces a summary containing
    zero total assessments and zero counts for every risk level.
    """
    expected_summary = {
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    summary = summarize_risk_assessments([])

    assert summary == expected_summary


# =============================================================================
# TESTING COMPLETE ASSET RISK REPORT GENERATION
# =============================================================================

def test_generate_asset_risk_report(
    populated_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that ATLAS generates a complete asset risk report.

    Confirm that the report contains the correct hostname,
    vulnerability summary, and risk assessments ordered
    from highest to lowest numerical risk score.
    """
    report = generate_asset_risk_report(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
    )
    expected_summary = {
        "total_assessments": 3,
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 0,
    }
    risk_scores = [
        assessment.risk_score
        for assessment in report.assessments
    ]

    assert isinstance(report, AssetRiskReport)
    assert report.hostname == "WEB-SERVER-01"
    assert report.summary == expected_summary
    assert risk_scores == [12, 8, 4]


# Verify that risk-report generation rejects assets missing from inventory.
def test_generate_asset_risk_report_rejects_missing_asset() -> None:
    """
    Verify that nonexistent assets cannot receive risk reports.

    Create an empty inventory and vulnerability registry, attempt
    to generate a report for an unknown hostname, and confirm
    that a descriptive ValueError is raised.
    """
    inventory = AssetInventory()
    registry = VulnerabilityRegistry()
    vulnerabilities = {}

    with pytest.raises(ValueError, match="MISSING-01"):
        generate_asset_risk_report(
            inventory=inventory,
            vulnerabilities=vulnerabilities,
            registry=registry,
            hostname="MISSING-01",
        )


# Verify that assets without vulnerabilities receive valid empty risk reports.
def test_generate_asset_risk_report_without_vulnerabilities() -> None:
    """
    Verify that an existing asset without vulnerabilities receives a valid report.

    Create an inventory containing one asset with no registered
    vulnerabilities, generate its risk report, and confirm that
    the report contains no assessments and a zero-valued summary.
    """
    inventory = AssetInventory()
    # Create a domain asset and register it in the inventory.
    asset = Asset(
        hostname="WEB-SERVER-01",
        ip_address="192.168.1.10",
        criticality="high",
    )
    inventory.add_asset(asset)
    registry = VulnerabilityRegistry()
    vulnerabilities = {}
    report = generate_asset_risk_report(
        inventory=inventory,
        vulnerabilities=vulnerabilities,
        registry=registry,
        hostname="WEB-SERVER-01",
    )

    assert isinstance(report, AssetRiskReport)
    assert report.hostname == "WEB-SERVER-01"
    assert report.assessments == []

    expected_summary = {
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    assert report.summary == expected_summary

# =============================================================================
# TESTING ASSET RISK REPORT SERIALIZATION
# =============================================================================

def test_asset_risk_report_serialization(
    populated_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that a complete asset risk report can be serialized.

    Confirm that Pydantic converts the report and its nested
    risk assessments into standard Python dictionaries.
    """
    report = generate_asset_risk_report(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
    )
    report_dict = report.model_dump()

    assert isinstance(report_dict, dict)
    assert report_dict["hostname"] == "WEB-SERVER-01"
    assert len(report_dict["assessments"]) == 3
    assert isinstance(report_dict["assessments"][0], dict)
    assert  report_dict["assessments"][0]["risk_score"] == 12


# =============================================================================
# TESTING ASSET RISK REPORT JSON ROUND-TRIP
# =============================================================================

def test_asset_risk_report_json_round_trip(
    populated_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that an asset risk report survives JSON serialization.

    Serialize the complete report to JSON, reconstruct it using
    Pydantic validation, and confirm that its original data
    and nested RiskAssessment objects are preserved.
    """
    report = generate_asset_risk_report(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
    )
    report_json = report.model_dump_json(indent=2)
    assert isinstance(report_json, str)

    restored_report = AssetRiskReport.model_validate_json(report_json)

    assert isinstance(restored_report, AssetRiskReport)
    assert restored_report.hostname == report.hostname
    assert restored_report.summary == report.summary
    assert isinstance(restored_report.assessments[0], RiskAssessment)
    assert restored_report == report


# =============================================================================
# TESTING ASSET RISK REPORT FILE PERSISTENCE
# =============================================================================

def test_save_asset_risk_report(
    tmp_path,
    populated_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that ATLAS saves a complete asset risk report to disk.

    Generate a risk report, save it to a temporary JSON file,
    and confirm that the file exists and contains the expected
    serialized report information.
    """
    report = generate_asset_risk_report(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
    )
    file_path = tmp_path / "asset_risk_report.json"
    save_asset_risk_report(
        report=report,
        file_path=file_path,
    )
    assert file_path.exists()

    report_json = file_path.read_text(encoding="utf-8")
    restored_report = AssetRiskReport.model_validate_json(report_json)
    assert restored_report == report


# =============================================================================
# TESTING ASSET RISK REPORT SAVE AND LOAD INTEGRATION
# =============================================================================

def test_save_and_load_asset_risk_report(
    tmp_path,
    populated_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that ATLAS can save and reload an asset risk report.

    Generate a complete risk report, persist it to a temporary
    JSON file, reload it through the ATLAS persistence function,
    and confirm that the restored report matches the original.
    """
    report = generate_asset_risk_report(
        inventory=populated_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
        hostname="WEB-SERVER-01",
    )
    file_path = tmp_path / "asset_risk_report.json"
    save_asset_risk_report(
        report=report,
        file_path=file_path,
    )
    restored_report = load_asset_risk_report(file_path)

    assert isinstance(restored_report, AssetRiskReport)
    assert restored_report == report


# =============================================================================
# TESTING MISSING ASSET RISK REPORT FILES
# =============================================================================

def test_load_asset_risk_report_missing_file(tmp_path):
    """
    Verify that loading a nonexistent risk report raises FileNotFoundError.

    Attempt to load a JSON report from a temporary path that
    does not contain a file and confirm the expected exception.
    """
    file_path = tmp_path / "missing_report.json"

    with pytest.raises(FileNotFoundError):
        load_asset_risk_report(file_path)


# =============================================================================
# TESTING CORRUPTED ASSET RISK REPORT FILES
# =============================================================================

def test_load_asset_risk_report_corrupted_json(tmp_path):
    """
    Verify that ATLAS rejects a risk report containing invalid JSON.

    Write malformed JSON into a temporary file and confirm that
    loading the report raises a Pydantic ValidationError.
    """
    file_path = tmp_path / "corrupted_report.json"
    file_path.write_text(
        "{'hostname': 'WEB-SERVER-01', 'summary':",
        encoding="utf-8",
    )

    with pytest.raises(ValidationError):
        load_asset_risk_report(file_path)


# =============================================================================
# TESTING INVENTORY-WIDE RISK REPORT GENERATION
# =============================================================================


def test_generate_inventory_risk_reports(
    multi_asset_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that ATLAS generates a risk report for every asset.

    Confirm that all registered assets receive reports, including
    assets without vulnerability associations.
    """
    reports = generate_inventory_risk_reports(
        inventory=multi_asset_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
    )
    assert len(reports) == 3
    assert all(
        isinstance(report, AssetRiskReport)
        for report in reports
    )

    hostnames = {
        report.hostname for report in reports
    }
    expected_hostnames = {
        "WEB-SERVER-01", "DB-SERVER-01", "WORKSTATION-01",
    }
    assert hostnames == expected_hostnames

    web_report = next(
        report for report in reports
        if report.hostname == "WEB-SERVER-01"
    )
    db_report = next(
        report for report in reports
        if report.hostname == "DB-SERVER-01"
    )
    workstation_report = next(
        report for report in reports
        if report.hostname == "WORKSTATION-01"
    )
    assert len(web_report.assessments) == 3
    assert len(db_report.assessments) == 0
    assert len(workstation_report.assessments) == 0


# =============================================================================
# TESTING INVENTORY-WIDE RISK SUMMARIES
# =============================================================================


def test_summarize_inventory_risk(
    multi_asset_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that inventory-wide risk summaries correctly aggregate
    assessment counts across all registered assets.
    """
    expected_summary = {
        "total_assets": 3,
        "total_assessments": 3,
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 0,
    }
    reports = generate_inventory_risk_reports(
        inventory=multi_asset_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
    )
    summary = summarize_inventory_risk(
        reports=reports,
    )

    assert summary == expected_summary


# =============================================================================
# TESTING ASSET RISK RANKINGS
# =============================================================================


def test_rank_assets_by_risk(
    multi_asset_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify that assets are ranked by their highest vulnerability
    risk score without modifying the original report list.
    """
    reports = generate_inventory_risk_reports(
        inventory=multi_asset_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
    )
    reports_copy = reports.copy()
    ranked_reports = rank_assets_by_risk(reports)
    remaining_hostnames = {
        report.hostname for report in ranked_reports[1:]
    }

    assert len(ranked_reports) == 3
    assert ranked_reports[0].hostname == "WEB-SERVER-01"
    assert len(ranked_reports[1].assessments) == 0
    assert len(ranked_reports[2].assessments) == 0
    assert reports == reports_copy
    assert ranked_reports is not reports
    assert remaining_hostnames == {
        "DB-SERVER-01",
        "WORKSTATION-01",
    }


# =============================================================================
# TESTING CUMULATIVE ASSET RISK
# =============================================================================


def test_calculate_total_asset_risk(
    multi_asset_inventory,
    sample_vulnerabilities,
    populated_registry,
):
    """
    Verify cumulative risk calculations for assets with
    and without registered vulnerabilities.
    """
    reports = generate_inventory_risk_reports(
        inventory=multi_asset_inventory,
        vulnerabilities=sample_vulnerabilities,
        registry=populated_registry,
    )
    web_report = next(
        report for report in reports
        if report.hostname == "WEB-SERVER-01"
    )
    db_report = next(
        report for report in reports
        if report.hostname == "DB-SERVER-01"
    )
    web_report_score = calculate_total_asset_risk(web_report)
    db_report_score = calculate_total_asset_risk(db_report)

    assert web_report_score == 24
    assert db_report_score == 0


# =============================================================================
# TESTING CUMULATIVE RISK RANKINGS
# =============================================================================


def test_rank_assets_by_total_risk():
    """
    Verify that assets are ranked by cumulative risk rather than
    their highest individual assessment score.

    Confirm that the original report list remains unchanged.
    """
    server_a = AssetRiskReport(
        hostname="SERVER-A",
        summary={
            "total_assessments": 2,
            "critical": 1,
            "high": 0,
            "medium": 0,
            "low": 1,
        },
        assessments=[
            RiskAssessment(
                hostname="SERVER-A",
                cve_id="CVE-2025-10001",
                risk_score=16,
                risk_level="critical",
            ),
            RiskAssessment(
                hostname="SERVER-A",
                cve_id="CVE-2025-10002",
                risk_score=1,
                risk_level="low",
            ),
        ],
    )

    server_b = AssetRiskReport(
        hostname="SERVER-B",
        summary={
            "total_assessments": 3,
            "critical": 0,
            "high": 3,
            "medium": 0,
            "low": 0,
        },
        assessments=[
            RiskAssessment(
                hostname="SERVER-B",
                cve_id="CVE-2025-20001",
                risk_score=9,
                risk_level="high",
            ),
            RiskAssessment(
                hostname="SERVER-B",
                cve_id="CVE-2025-20002",
                risk_score=9,
                risk_level="high",
            ),
            RiskAssessment(
                hostname="SERVER-B",
                cve_id="CVE-2025-20003",
                risk_score=9,
                risk_level="high",
            ),
        ],
    )

    server_c = AssetRiskReport(
        hostname="SERVER-C",
        summary={
            "total_assessments": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
        assessments=[],
    )

    reports = [server_a, server_b, server_c]
    reports_copy = reports.copy()
    ranked_reports = rank_assets_by_total_risk(reports)
    hostnames = [report.hostname for report in ranked_reports]
    expected_hostnames = [
        "SERVER-B",
        "SERVER-A",
        "SERVER-C",
    ]

    assert hostnames == expected_hostnames
    assert reports == reports_copy
    assert ranked_reports is not reports
    

# =============================================================================
# TESTING RiskAssessment MODEL VALIDATION
# =============================================================================


