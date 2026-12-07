"""
Automated tests for the ATLAS cybersecurity risk API.

Responsibilities:
    - Verify individual asset risk report responses.
    - Validate risk calculations and classifications.
    - Verify risk assessment summary statistics.
    - Test risk assessment prioritization.
    - Validate HTTP error handling.
"""

from typing import Any

from fastapi.testclient import TestClient
from httpx2 import Response

# =============================================================================
# INDIVIDUAL ASSET RISK REPORT TESTS
# =============================================================================


# Verify that an asset with an associated vulnerability produces a risk report.
def test_get_asset_risk_report_success(
    api_client: TestClient,
) -> None:
    """
    Verify successful risk report generation for an existing asset.

    Create an asset and vulnerability through the API, establish
    their association, and request the asset's risk report.

    Confirm that the response contains the expected risk score,
    risk classification, summary statistics, and asset information.

    Args:
        api_client: FastAPI test client backed by an isolated
            SQLite test database.
    """
    # Arrange: Create an asset with critical criticality.
    asset_payload = {
        "hostname": "RISK-SERVER-01",
        "ip_address": "192.168.1.100",
        "criticality": "CRITICAL",
    }
    asset_response = api_client.post("/assets", json=asset_payload)

    assert asset_response.status_code == 201
    assert asset_response.json() == asset_payload

    # Arrange: Create a vulnerability with high severity.
    vulnerability_payload = {
        "cve_id": "CVE-2026-12345",
        "description": "Test vulnerability for risk assessment.",
        "severity": "HIGH",
    }
    vulnerability_response = api_client.post(
        "/vulnerabilities",
        json=vulnerability_payload,
    )

    assert vulnerability_response.status_code == 201
    assert vulnerability_response.json() == vulnerability_payload

    # Arrange: Associate the vulnerability with the asset.
    association_response = api_client.post(
        "/assets/RISK-SERVER-01/vulnerabilities/CVE-2026-12345",
    )

    assert association_response.status_code == 201

    # Act: Request the asset's risk report.
    risk_response = api_client.get("/risk/assets/RISK-SERVER-01")

    # Assert: Verify the HTTP response status.
    assert risk_response.status_code == 200

    data = risk_response.json()

    # Assert: Verify the report hostname.
    assert data["hostname"] == "RISK-SERVER-01"

    # Assert: Verify the summary statistics.
    assert data["summary"] == {
        "total_assessments": 1,
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    # Assert: Verify the individual risk assessment.
    assert len(data["assessments"]) == 1
    assert data["assessments"][0] == {
        "hostname": "RISK-SERVER-01",
        "cve_id": "CVE-2026-12345",
        "risk_score": 12,
        "risk_level": "critical",
    }


# Verify that an asset without vulnerabilities produces an empty risk report.
def test_get_asset_risk_report_empty(
    api_client: TestClient,
) -> None:
    """
    Verify risk report generation for an asset without vulnerabilities.

    Create an asset without establishing any vulnerability
    associations and request its risk report.

    Confirm that the endpoint returns HTTP 200, zero-valued
    summary statistics, and an empty assessment collection.

    Args:
        api_client: FastAPI test client backed by an isolated
            SQLite test database.
    """
    # Arrange: Create an asset without associated vulnerabilities.
    payload = {
        "hostname": "RISK-CLEAN-01",
        "ip_address": "192.168.1.101",
        "criticality": "HIGH",
    }
    response = api_client.post("/assets", json=payload)

    assert response.status_code == 201

    # Act: Request the asset's risk report.
    risk_response = api_client.get("/risk/assets/RISK-CLEAN-01")

    # Assert: Verify the HTTP response status.
    assert risk_response.status_code == 200

    # Deserialize the JSON response.
    data = risk_response.json()

    # Assert: Verify the report hostname.
    assert data["hostname"] == "RISK-CLEAN-01"

    # Assert: Verify the empty summary statistics.
    assert data["summary"] == {
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    # Assert: Verify the empty assessment collection.
    assert data["assessments"] == []


# Verify that requesting a risk report for a nonexistent asset returns HTTP 404.
def test_get_asset_risk_report_missing(
    api_client: TestClient,
) -> None:
    """
    Verify risk report error handling for a nonexistent asset.

    Request a risk report using a hostname that does not exist
    in the isolated test database.

    Confirm that the endpoint returns HTTP 404 and an appropriate
    error message identifying the missing asset.

    Args:
        api_client: FastAPI test client backed by an isolated
            SQLite test database.
    """
    # Act: Request a risk report for a nonexistent asset.
    response = api_client.get(
        "/risk/assets/RISK-MISSING-01",
    )
    # Assert: Verify the HTTP response status.
    assert response.status_code == 404

    # Deserialize the JSON response.
    data = response.json()

    # Assert: Verify the error message.
    assert data["detail"] == "Asset 'RISK-MISSING-01' does not exist."


# Verify risk report generation for an asset with multiple vulnerabilities.
def test_get_asset_risk_report_multiple(
    api_client: TestClient,
) -> None:
    """
    Verify risk report generation for multiple associated vulnerabilities.

    Create an asset and multiple vulnerabilities with different
    severity levels, establish their associations, and request
    the asset's risk report.

    Confirm that all vulnerabilities are assessed correctly,
    summary statistics reflect their calculated risk levels,
    and assessments are prioritized by descending risk score.

    Args:
        api_client: FastAPI test client backed by an isolated
            SQLite test database.
    """
    # Arrange: Create an asset with high criticality.
    asset_payload = {
        "hostname": "RISK-MULTI-01",
        "ip_address": "192.168.1.102",
        "criticality": "HIGH",
    }
    asset_response = api_client.post("/assets", json=asset_payload)

    assert asset_response.status_code == 201

    # Arrange: Define multiple vulnerability payloads.
    vulnerability_payloads = [
        {
            "cve_id": "CVE-2026-11111",
            "description": "First of four vulnerabilities.",
            "severity": "LOW",
        },
        {
            "cve_id": "CVE-2026-22222",
            "description": "Second of four vulnerabilities.",
            "severity": "CRITICAL",
        },
        {
            "cve_id": "CVE-2026-33333",
            "description": "Third of four vulnerabilities.",
            "severity": "MEDIUM",
        },
        {
            "cve_id": "CVE-2026-44444",
            "description": "Fourth of four vulnerabilities.",
            "severity": "HIGH",
        },
    ]

    for payload in vulnerability_payloads:
        response = api_client.post(
            "/vulnerabilities",
            json=payload,
        )

        assert response.status_code == 201

        cve_id = payload["cve_id"]

        # Arrange: Create and associate each vulnerability.
        association_response = api_client.post(
            f"/assets/RISK-MULTI-01/vulnerabilities/{cve_id}"
        )

        assert association_response.status_code == 201

    # Act: Request the asset's risk report.
    risk_response = api_client.get("/risk/assets/RISK-MULTI-01")

    # Assert: Verify the HTTP response status.
    assert risk_response.status_code == 200

    # Deserialize the JSON response.
    risk_data = risk_response.json()

    # Assert: Verify the report hostname.
    assert risk_data["hostname"] == "RISK-MULTI-01"

    # Assert: Verify the summary statistics.
    assert risk_data["summary"] == {
        "total_assessments": 4,
        "critical": 1,
        "high": 2,
        "medium": 0,
        "low": 1,
    }

    # Assert: Verify the assessment count.
    assert len(risk_data["assessments"]) == 4

    # Assert: Verify the prioritized risk assessments.
    assert risk_data["assessments"] == [
        {
            "hostname": "RISK-MULTI-01",
            "cve_id": "CVE-2026-22222",
            "risk_score": 12,
            "risk_level": "critical",
        },
        {
            "hostname": "RISK-MULTI-01",
            "cve_id": "CVE-2026-44444",
            "risk_score": 9,
            "risk_level": "high",
        },
        {
            "hostname": "RISK-MULTI-01",
            "cve_id": "CVE-2026-33333",
            "risk_score": 6,
            "risk_level": "high",
        },
        {
            "hostname": "RISK-MULTI-01",
            "cve_id": "CVE-2026-11111",
            "risk_score": 3,
            "risk_level": "low",
        },
    ]


# Verify that removing a vulnerability association updates the asset risk report.
def test_get_asset_risk_report_after_removal(
    api_client: TestClient,
) -> None:
    """
    Verify that asset risk reports reflect removed vulnerability associations.

    Create an asset and vulnerability, establish their association,
    and verify that the initial risk report contains an assessment.

    Remove the vulnerability association and request an updated
    risk report.

    Confirm that the updated report contains zero-valued summary
    statistics and an empty assessment collection while the
    vulnerability remains registered in the inventory.

    Args:
        api_client: FastAPI test client backed by an isolated
            SQLite test database.
    """
    # Arrange: Create an asset with critical criticality.
    asset_payload = {
        "hostname": "RISK-REMOVE-01",
        "ip_address": "192.168.1.103",
        "criticality": "CRITICAL",
    }
    asset_response = api_client.post(
        "/assets",
        json=asset_payload,
    )

    assert asset_response.status_code == 201

    # Arrange: Create a vulnerability with critical severity.
    vulnerability_payload = {
        "cve_id": "CVE-2026-55555",
        "description": "Test vulnerability association removal.",
        "severity": "CRITICAL",
    }
    vulnerability_response = api_client.post(
        "/vulnerabilities",
        json=vulnerability_payload,
    )

    assert vulnerability_response.status_code == 201

    # Arrange: Associate the vulnerability with the asset.
    association_response = api_client.post(
        "/assets/RISK-REMOVE-01/vulnerabilities/CVE-2026-55555"
    )

    assert association_response.status_code == 201

    # Verify the initial risk report.
    initial_response = api_client.get("/risk/assets/RISK-REMOVE-01")

    assert initial_response.status_code == 200

    initial_data = initial_response.json()

    assert len(initial_data["assessments"]) == 1

    assert initial_data["assessments"][0] == {
        "hostname": "RISK-REMOVE-01",
        "cve_id": "CVE-2026-55555",
        "risk_score": 16,
        "risk_level": "critical",
    }

    # Act: Remove the vulnerability association.
    deletion_response = api_client.delete(
        "/assets/RISK-REMOVE-01/vulnerabilities/CVE-2026-55555",
    )

    # Assert: Verify successful association removal.
    assert deletion_response.status_code == 204

    # Request the updated risk report.
    updated_response = api_client.get(
        "/risk/assets/RISK-REMOVE-01",
    )

    # Assert: Verify the HTTP response status.
    assert updated_response.status_code == 200

    # Deserialize the updated JSON response.
    data = updated_response.json()

    # Assert: Verify the report hostname.
    assert data["hostname"] == "RISK-REMOVE-01"

    # Assert: Verify the updated summary statistics.
    assert data["summary"] == {
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    # Assert: Verify the empty assessment collection.
    assert data["assessments"] == []

    # Assert: Verify the vulnerability remains registered.
    retrieved_vulnerability_response = api_client.get(
        "/vulnerabilities/CVE-2026-55555",
    )

    assert retrieved_vulnerability_response.status_code == 200


# Verify inventory-wide risk reporting when no assets exist.
def test_get_inventory_risk_reports_empty(
    api_client: TestClient,
) -> None:
    """
    Verify inventory-wide risk reporting against an empty database.

    Confirm that the API returns HTTP 200 and an empty collection
    of risk reports when no assets exist in persistent storage.

    Args:
        api_client: FastAPI test client using an isolated database.
    """
    # Act: Request inventory-wide risk reports.
    response = api_client.get("/risk/assets")

    # Assert: Verify the successful HTTP response.
    assert response.status_code == 200

    # Verify that the returned report collection is empty.
    data = response.json()

    assert data == []


# Verify inventory-wide risk reporting with multiple registered assets.
def test_get_inventory_risk_reports_multiple(
    api_client: TestClient,
) -> None:
    """
    Verify inventory-wide risk reporting for multiple assets.

    Confirm that the API returns accurate risk assessments,
    prioritized vulnerability risks, and summary statistics
    for all registered assets, including assets without
    associated vulnerabilities.

    Args:
        api_client: FastAPI test client using an isolated database.
    """
    # Arrange: Define the asset payloads.
    asset_payloads = [
        {
            "hostname": "RISK-WEB-01",
            "ip_address": "192.168.1.10",
            "criticality": "HIGH",
        },
        {
            "hostname": "RISK-DB-01",
            "ip_address": "192.168.1.20",
            "criticality": "CRITICAL",
        },
        {
            "hostname": "RISK-CLEAN-01",
            "ip_address": "192.168.1.30",
            "criticality": "LOW",
        },
    ]

    # Register all assets.
    for asset in asset_payloads:
        response = api_client.post("/assets", json=asset)
        assert response.status_code == 201

    # Define the vulnerability payloads.
    vulnerability_payloads = [
        {
            "cve_id": "CVE-2026-11111",
            "description": "Test high severity vulnerability.",
            "severity": "HIGH",
        },
        {
            "cve_id": "CVE-2026-22222",
            "description": "Test critical severity vulnerability.",
            "severity": "CRITICAL",
        },
    ]

    # Register all vulnerabilities.
    for vulnerability in vulnerability_payloads:
        response = api_client.post(
            "/vulnerabilities",
            json=vulnerability,
        )
        assert response.status_code == 201

    # Establish the asset-vulnerability relationships.
    associations = [
        ("RISK-WEB-01", "CVE-2026-11111"),
        ("RISK-WEB-01", "CVE-2026-22222"),
        ("RISK-DB-01", "CVE-2026-22222"),
    ]

    for hostname, cve_id in associations:
        response = api_client.post(f"/assets/{hostname}/vulnerabilities/{cve_id}")
        assert response.status_code == 201

    # Act: Request inventory-wide risk reports.
    response = api_client.get("/risk/assets")

    # Assert: Verify the successful HTTP response.
    assert response.status_code == 200

    # Deserialize the response and verify the report count.
    data = response.json()

    assert len(data) == 3

    # Map the returned reports by hostname.
    reports_by_hostname = {report["hostname"]: report for report in data}

    # Verify the expected asset hostnames.
    assert set(reports_by_hostname) == {
        "RISK-WEB-01",
        "RISK-DB-01",
        "RISK-CLEAN-01",
    }

    # Verify the web server's risk report.
    web_report = reports_by_hostname["RISK-WEB-01"]

    assert web_report["summary"] == {
        "total_assessments": 2,
        "critical": 1,
        "high": 1,
        "medium": 0,
        "low": 0,
    }

    assert web_report["assessments"] == [
        {
            "hostname": "RISK-WEB-01",
            "cve_id": "CVE-2026-22222",
            "risk_score": 12,
            "risk_level": "critical",
        },
        {
            "hostname": "RISK-WEB-01",
            "cve_id": "CVE-2026-11111",
            "risk_score": 9,
            "risk_level": "high",
        },
    ]

    # Verify the database server's risk report.
    db_report = reports_by_hostname["RISK-DB-01"]

    assert db_report["summary"] == {
        "total_assessments": 1,
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    assert db_report["assessments"] == [
        {
            "hostname": "RISK-DB-01",
            "cve_id": "CVE-2026-22222",
            "risk_score": 16,
            "risk_level": "critical",
        },
    ]

    # Verify the clean server's risk report.
    clean_report = reports_by_hostname["RISK-CLEAN-01"]

    assert clean_report["summary"] == {
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    assert clean_report["assessments"] == []


# Verify inventory-wide risk summary statistics against an empty database.
def test_get_inventory_risk_summary_empty(
    api_client: TestClient,
) -> None:
    """
    Verify inventory-wide risk summary generation for an empty inventory.

    Confirm that the API returns HTTP 200 and zero-valued
    statistics for all inventory and risk classification
    counts when no assets exist in persistent storage.

    Args:
        api_client: FastAPI test client using an isolated database.
    """
    # Act: Request the inventory-wide risk summary.
    response = api_client.get("/risk/summary")

    assert response.status_code == 200

    # Deserialize the returned risk summary.
    data = response.json()

    # Verify that all inventory risk statistics are zero.
    assert data == {
        "total_assets": 0,
        "total_assessments": 0,
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }


# Verify aggregated inventory risk statistics across multiple registered assets.
def test_get_inventory_risk_summary_multiple(
    api_client: TestClient,
) -> None:
    """
    Verify inventory-wide risk summary generation for multiple assets.

    Confirm that the API accurately aggregates asset counts,
    risk assessment totals, and risk classification counts
    across multiple registered assets, including shared
    vulnerabilities and assets without associated vulnerabilities.

    Args:
        api_client: FastAPI test client using an isolated database.
    """
    # Arrange: Define the asset payloads.
    asset_payloads = [
        {
            "hostname": "SUMMARY-WEB-01",
            "ip_address": "192.168.1.10",
            "criticality": "HIGH",
        },
        {
            "hostname": "SUMMARY-DB-01",
            "ip_address": "192.168.1.20",
            "criticality": "CRITICAL",
        },
        {
            "hostname": "SUMMARY-CLEAN-01",
            "ip_address": "192.168.1.30",
            "criticality": "LOW",
        },
    ]

    # Register all assets.
    for payload in asset_payloads:
        response = api_client.post("/assets", json=payload)
        assert response.status_code == 201

    # Define the vulnerability payloads.
    vulnerability_payloads = [
        {
            "cve_id": "CVE-2026-11111",
            "description": "First of two test vulnerabilities.",
            "severity": "HIGH",
        },
        {
            "cve_id": "CVE-2026-22222",
            "description": "Second of two test vulnerabilities.",
            "severity": "CRITICAL",
        },
    ]

    # Register all vulnerabilities.
    for payload in vulnerability_payloads:
        response = api_client.post("/vulnerabilities", json=payload)
        assert response.status_code == 201

    # Establish the asset-vulnerability relationships.
    associations = [
        ("SUMMARY-WEB-01", "CVE-2026-11111"),
        ("SUMMARY-WEB-01", "CVE-2026-22222"),
        ("SUMMARY-DB-01", "CVE-2026-22222"),
    ]

    for hostname, cve_id in associations:
        response = api_client.post(f"/assets/{hostname}/vulnerabilities/{cve_id}")
        assert response.status_code == 201

    # Act: Request the inventory-wide risk summary.
    response = api_client.get("/risk/summary")

    # Assert: Verify the successful HTTP response.
    assert response.status_code == 200

    # Deserialize the returned risk summary.
    data = response.json()

    # Verify the aggregated inventory risk statistics.
    assert data == {
        "total_assets": 3,
        "total_assessments": 3,
        "critical": 2,
        "high": 1,
        "medium": 0,
        "low": 0,
    }


# Verify asset risk rankings when no assets exist in persistent storage.
def test_get_asset_risk_rankings_empty(
    api_client: TestClient,
) -> None:
    """
    Verify asset risk ranking generation for an empty inventory.

    Confirm that the API returns HTTP 200 and an empty
    collection of ranked asset risk reports when no
    registered assets exist in persistent storage.

    Args:
        api_client: FastAPI test client using an isolated database.
    """
    # Act: Request the asset risk rankings.
    response: Response = api_client.get("/risk/rankings")

    # Assert: Verify the successful HTTP response.
    assert response.status_code == 200

    # Deserialize the returned asset risk rankings.
    data: list[dict[str, object]] = response.json()

    # Verify that the ranked report collection is empty.
    assert data == []


# Verify asset risk rankings for a populated asset inventory.
def test_get_asset_risk_rankings_populated(
    api_client: TestClient,
) -> None:
    """
    Verify asset risk rankings for a populated asset inventory.

    Confirm that registered assets are ranked in descending
    order according to their highest individual vulnerability
    risk score, rather than their cumulative risk score.

    Verify that assets without associated vulnerabilities
    are included at the end of the ranked collection.

    Args:
        api_client: FastAPI test client using an isolated database.
    """
    # Arrange: Define the test asset inventory.
    asset_payloads: list[dict[str, str]] = [
        {
            "hostname": "RISK-WEB-01",
            "ip_address": "192.168.1.10",
            "criticality": "HIGH",
        },
        {
            "hostname": "RISK-CLEAN-01",
            "ip_address": "192.168.1.30",
            "criticality": "LOW",
        },
        {
            "hostname": "RISK-DB-01",
            "ip_address": "192.168.1.20",
            "criticality": "CRITICAL",
        },
    ]

    # Register the test assets.
    for payload in asset_payloads:
        response: Response = api_client.post("/assets", json=payload)

        assert response.status_code == 201

    # Define the test vulnerabilities.
    vulnerability_payloads: list[dict[str, str]] = [
        {
            "cve_id": "CVE-2026-11111",
            "description": "First of two test vulnerabilities.",
            "severity": "HIGH",
        },
        {
            "cve_id": "CVE-2026-22222",
            "description": "Second of two test vulnerabilities.",
            "severity": "CRITICAL",
        },
    ]

    # Register the test vulnerabilities.
    for payload in vulnerability_payloads:
        response = api_client.post("/vulnerabilities", json=payload)

        assert response.status_code == 201

    # Define the asset-vulnerability associations.
    web_associations: list[str] = [
        "CVE-2026-11111",
        "CVE-2026-22222",
    ]

    # Associate the vulnerabilities with their respective assets.
    for association in web_associations:
        response = api_client.post(
            f"/assets/RISK-WEB-01/vulnerabilities/{association}",
        )

        assert response.status_code == 201

    db_association: Response = api_client.post(
        "/assets/RISK-DB-01/vulnerabilities/CVE-2026-22222",
    )

    assert db_association.status_code == 201

    # Act: Request the asset risk rankings.
    response = api_client.get("/risk/rankings")

    # Assert: Verify the successful HTTP response.
    assert response.status_code == 200

    # Deserialize the returned asset risk rankings.
    data: list[dict[str, Any]] = response.json()

    # Verify the total number of ranked assets.
    assert len(data) == 3

    # Verify the asset ranking order.
    ranked_hostnames: list[str] = [report["hostname"] for report in data]

    assert ranked_hostnames == [
        "RISK-DB-01",
        "RISK-WEB-01",
        "RISK-CLEAN-01",
    ]

    # Verify the highest individual risk scores.
    assert data[0]["assessments"][0]["risk_score"] == 16
    assert data[1]["assessments"][0]["risk_score"] == 12

    # Verify that the clean asset contains no risk assessments.
    assert data[2]["assessments"] == []
