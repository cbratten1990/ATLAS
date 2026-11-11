"""
Unit tests for the ATLAS vulnerability management components.

Verify vulnerability model creation, field validation,
severity classification, and serialization behavior
to ensure reliable handling of security vulnerability data.
"""
import pytest
from pydantic import ValidationError

from atlas.vulnerabilities import (
    AssetVulnerability,
    Vulnerability,
    VulnerabilityRegistry,
)

# =========================================
# FIXTURES
# =========================================

@pytest.fixture
def populated_vulnerability_registry():
    """
    Create a vulnerability registry containing sample associations.

    Register multiple vulnerabilities across organizational assets
    to support lookup, filtering, and relationship tests.
    """
    registry = VulnerabilityRegistry()
    associations = [
        ("WEB-SERVER-01", "CVE-2025-12345"),
        ("WEB-SERVER-01", "CVE-2025-12349"),
        ("DB-SERVER-01", "CVE-2025-12350")
    ]

    for hostname, cve_id in associations:
        registry.register_association(
            AssetVulnerability(
                hostname=hostname,
                cve_id=cve_id
            )
        )

    return registry
# =========================================
# TESTING VULNERABILITY CLASS
# =========================================

def test_create_valid_vulnerability():
    """
    Verify that ATLAS creates a valid vulnerability record.

    Confirm that the Vulnerability model stores the
    supplied identifier, description, and severity.
    """
    vulnerability = Vulnerability(
        cve_id="CVE-2025-12345",
        description="Remote code execution vulnerability",
        severity="critical",
    )

    assert vulnerability.cve_id == "CVE-2025-12345"
    assert vulnerability.description == "Remote code execution vulnerability"
    assert vulnerability.severity == "critical"


def test_reject_invalid_vulnerability_severity():
    """
    Verify that ATLAS rejects unsupported vulnerability severity values.

    Confirm that Pydantic raises a ValidationError when
    a vulnerability is assigned an unrecognized severity.
    """
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id="CVE-2025-12348",
            description="Remote code execution vulnerability",
            severity="extreme",
        )


@pytest.mark.parametrize(
    "severity",
    ["low", "medium", "high", "critical"],
)
def test_accept_valid_vulnerability_severities(severity):
    """
    Verify that ATLAS accepts all supported vulnerability severities.

    Confirm that each permitted severity classification
    can be assigned to a valid Vulnerability instance.
    """
    vulnerability = Vulnerability(
        cve_id="CVE-2025-12349",
        description="SQL-injection vulnerability",
        severity=severity,
    )    

    assert vulnerability.severity == severity


@pytest.mark.parametrize(
    "invalid_cve",
    [
        "CVE-2025-123",
        "CVE-25-12345",
        "INVALID-2025-12345",
        "CVE-2025-ABCD",
    ],
)
def test_reject_invalid_cve_identifiers(invalid_cve):
    """
    Verify that ATLAS rejects incorrectly formatted CVE identifiers.

    Confirm that Pydantic raises a ValidationError when
    a vulnerability identifier violates the required CVE format.
    """
    with pytest.raises(ValidationError):
        Vulnerability(
            cve_id=invalid_cve,
            description="Outdated firmware vulnerability",
            severity="medium",
        )


@pytest.mark.parametrize(
    "invalid_description",
    ["", " ", "     ", "\t", "\n"],
)
def test_reject_empty_vulnerability_descriptions(invalid_description):
    """
    Verify that ATLAS rejects empty or whitespace-only descriptions.

    Confirm that Pydantic raises a ValidationError when
    a vulnerability description contains no meaningful text.
    """
    with pytest.raises(ValidationError) as exc_info:
        Vulnerability(
            cve_id="CVE-2026-123456",
            description=invalid_description,
            severity="medium",
        )

    errors = exc_info.value.errors()
    assert errors[0]["loc"] == ("description",)

# =========================================
# TESTING AssetVulnerability CLASS
# =========================================

def test_create_asset_vulnerability_association():
    """
    Verify that ATLAS creates an asset-vulnerability association.

    Confirm that AssetVulnerability stores the hostname
    and CVE identifier linking an asset to a vulnerability.
    """
    asset_vulnerability = AssetVulnerability(
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
    )

    assert asset_vulnerability.hostname == "WEB-SERVER-01"
    assert asset_vulnerability.cve_id == "CVE-2025-12345"

# =========================================
# TESTING VulnerabilityRegistry CLASS
# =========================================

def test_register_asset_vulnerability_association():
    """
    Verify that ATLAS registers an asset-vulnerability relationship.

    Confirm that the vulnerability registry stores the
    hostname and CVE identifier in the expected tuple order.
    """
    registry = VulnerabilityRegistry()
    asset_vulnerability = AssetVulnerability(
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
    )
    registry.register_association(asset_vulnerability)

    assert ("WEB-SERVER-01", "CVE-2025-12345") in registry.associations
    assert len(registry.associations) == 1


def test_register_duplicate_asset_vulnerability_association():
    """
    Verify that ATLAS does not store duplicate asset-vulnerability relationships.

    Confirm that registering the same hostname and CVE identifier
    multiple times results in only one stored association.
    """
    registry = VulnerabilityRegistry()
    asset_vulnerability = AssetVulnerability(
        hostname="WEB-SERVER-01",
        cve_id="CVE-2025-12345",
    )
    registry.register_association(asset_vulnerability)
    registry.register_association(asset_vulnerability)

    assert len(registry.associations) == 1
    assert ("WEB-SERVER-01", "CVE-2025-12345") in registry.associations


def test_get_vulnerabilities_for_asset(populated_vulnerability_registry):
    """
    Verify that ATLAS retrieves vulnerabilities for a specific asset.

    Confirm that the registry returns only CVE identifiers
    associated with the requested hostname, excluding
    vulnerabilities belonging to other assets.
    """
    vulnerabilities = populated_vulnerability_registry.get_vulnerabilities_for_asset(
        hostname="WEB-SERVER-01"
    )

    assert vulnerabilities == {"CVE-2025-12345", "CVE-2025-12349"}


def test_get_vulnerabilities_for_asset_with_no_matches(
    populated_vulnerability_registry,
):
    """
    Verify that ATLAS handles assets with no vulnerability associations.

    Confirm that the registry returns an empty set when
    the requested hostname has no registered vulnerabilities.
    """
    vulnerabilities = populated_vulnerability_registry.get_vulnerabilities_for_asset(
        hostname="BACKUP-SERVER-01"
    )

    assert vulnerabilities == set()


def test_get_assets_for_vulnerability(populated_vulnerability_registry):
    """
    Verify that ATLAS retrieves assets associated with a vulnerability.

    Confirm that the registry returns only hostnames
    associated with the requested CVE identifier.
    """
    assets = populated_vulnerability_registry.get_assets_for_vulnerability(
        cve_id="CVE-2025-12345"
    )

    assert assets == {"WEB-SERVER-01"}