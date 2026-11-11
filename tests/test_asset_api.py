"""
Integration tests for ATLAS asset management API endpoints.

Verify the HTTP behavior of FastAPI routes using TestClient and
an isolated SQLAlchemy test database.

Test coverage includes:
    - API health and availability.
    - Asset creation and database persistence.
    - Duplicate asset rejection and record preservation.
    - Individual asset retrieval.
    - Asset inventory listing and criticality filtering.
    - Asset vulnerability retrieval, including missing and shared records.

Use dependency overrides to ensure API requests operate against
the pytest database session rather than the development database.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from atlas.database import AssetRecord

# =============================================================================
# HEALTH CHECK API TESTS
# =============================================================================


# Verify that the health endpoint reports successful API availability.
def test_health_check_returns_healthy(api_client: TestClient) -> None:
    """
    Verify that the ATLAS health endpoint responds successfully.

    Send a GET request to the health endpoint and confirm that
    HTTP 200 is returned with the expected healthy status payload.
    """
    response = api_client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


# =============================================================================
# ASSET CREATION API TESTS
# =============================================================================


# Verify that a valid asset is created and persisted through the API.
def test_create_asset_returns_201(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify successful asset creation and database persistence.

    Submit a valid asset payload to the asset creation endpoint.

    Confirm that HTTP 201 is returned with the expected asset data
    and that the corresponding record is stored in the test database.
    """
    payload = {
        "hostname": "API-WEB-01",
        "ip_address": "192.168.1.100",
        "criticality": "HIGH",
    }

    response = api_client.post("/assets", json=payload)

    assert response.status_code == 201
    assert response.json() == payload

    stored_asset = db_session.get(AssetRecord, "API-WEB-01")

    assert stored_asset is not None
    assert stored_asset.hostname == "API-WEB-01"
    assert stored_asset.ip_address == "192.168.1.100"
    assert stored_asset.criticality == "HIGH"


# Verify that duplicate asset creation is rejected without modifying data.
def test_create_duplicate_asset_returns_409(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that duplicate asset creation returns HTTP 409 Conflict.

    Create an initial asset and attempt to create another asset
    using the same hostname but different attribute values.

    Confirm that the duplicate request is rejected and that
    the original database record remains unchanged.
    """
    original_payload = {
        "hostname": "API-WEB-01",
        "ip_address": "192.168.1.100",
        "criticality": "HIGH",
    }

    duplicate_payload = {
        "hostname": "API-WEB-01",
        "ip_address": "192.168.1.200",
        "criticality": "LOW",
    }

    first_response = api_client.post("/assets", json=original_payload)
    duplicate_response = api_client.post("/assets", json=duplicate_payload)

    assert first_response.status_code == 201
    assert duplicate_response.status_code == 409
    assert duplicate_response.json() == {
        "detail": "Asset 'API-WEB-01' already exists."
    }

    stored_asset = db_session.get(AssetRecord, "API-WEB-01")

    assert stored_asset is not None
    assert stored_asset.ip_address == "192.168.1.100"
    assert stored_asset.criticality == "HIGH"


# Verify that asset creation rejects empty or whitespace-only hostnames.
@pytest.mark.parametrize(
    "hostname",
    [
        "",
        " ",
        "   ",
        "\t",
        "\n",
    ],
)
def test_create_asset_rejects_blank_hostname(
    api_client: TestClient,
    hostname: str,
) -> None:
    """
    Verify that asset creation requires a meaningful hostname.

    Submit asset creation requests containing empty and
    whitespace-only hostnames.

    Confirm that FastAPI rejects each request with HTTP 422.
    """
    asset_payload = {
        "hostname": hostname,
        "ip_address": "192.168.1.10",
        "criticality": "HIGH",
    }
    response = api_client.post(
        "/assets", 
        json=asset_payload,
    )

    assert response.status_code == 422


# =============================================================================
# ASSET INVENTORY LISTING API TESTS
# =============================================================================


# Verify that listing an empty inventory returns an empty JSON array.
def test_list_assets_returns_empty_list(
    api_client: TestClient,
) -> None:
    """
    Verify that an empty asset inventory returns an empty collection.

    Request the complete asset inventory when no asset records exist.

    Confirm that the endpoint returns HTTP 200 with an empty JSON
    array rather than an error or null response.
    """
    response = api_client.get("/assets")

    assert response.status_code == 200
    assert response.json() == []


# =============================================================================
# ASSET INVENTORY FILTERING API TESTS
# =============================================================================

# Verify that the asset API filters records by criticality.
def test_list_assets_filters_by_criticality(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that GET /assets returns only assets matching the filter.

    Confirm that the API excludes assets with other criticality
    levels and returns matching assets in hostname order.
    """
    asset_1 = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    asset_2 = AssetRecord(
        hostname="DB-01",
        ip_address="192.168.1.20",
        criticality="HIGH",
    )
    asset_3 = AssetRecord(
        hostname="PC-01",
        ip_address="192.168.1.30",
        criticality="LOW",
    )
    db_session.add_all([asset_1, asset_2, asset_3])
    db_session.commit()
    asset_by_criticality_response = api_client.get(
        "/assets",
        params={"criticality": "HIGH"},
    )

    response_data = asset_by_criticality_response.json()

    assert len(response_data) == 2

    actual_hostnames = [
        asset["hostname"]
        for asset in response_data
    ]
    assert actual_hostnames == ["DB-01", "WEB-01"]

    actual_criticalities = [
        asset["criticality"]
        for asset in response_data
    ]
    assert actual_criticalities == ["HIGH", "HIGH"]


# Verify that an unmatched API criticality filter returns an empty list.
def test_list_assets_filter_returns_empty_list(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that GET /assets returns an empty list when no assets match.

    Confirm that the API responds with HTTP 200 and an empty JSON
    array when the database contains assets of other criticalities.
    """
    asset = AssetRecord(
        hostname="WEB-01",
        ip_address="192.168.1.10",
        criticality="HIGH",
    )
    db_session.add(asset)
    db_session.commit()
    asset_by_criticality_response = api_client.get(
        "/assets",
        params={"criticality": "CRITICAL"},
    )

    assert asset_by_criticality_response.status_code == 200

    data = asset_by_criticality_response.json()

    assert data == []


# Verify that invalid asset criticality filters are rejected by the API.
def test_list_assets_filter_rejects_invalid_criticality(
    api_client: TestClient,
) -> None:
    """
    Verify that GET /assets rejects unsupported criticality values.

    Submit an invalid criticality query parameter and confirm that
    FastAPI returns HTTP 422 instead of processing the request.
    """
    invalid_response = api_client.get(
        "/assets",
        params={"criticality": "EXTREME"},
    )

    assert invalid_response.status_code == 422
    assert "detail" in invalid_response.json()
    

# =============================================================================
# ASSET RETRIEVAL API TESTS
# =============================================================================


# Verify that an existing asset can be retrieved using its hostname.
def test_get_existing_asset_returns_200(
    api_client: TestClient,
) -> None:
    """
    Verify successful retrieval of an existing asset through the API.

    Create an asset using the asset creation endpoint and retrieve
    it using its unique hostname.

    Confirm that HTTP 200 is returned and the response contains
    the expected asset information.
    """
    payload = {
        "hostname": "API-DB-01",
        "ip_address": "192.168.1.50",
        "criticality": "CRITICAL",
    }

    create_response = api_client.post("/assets", json=payload)

    assert create_response.status_code == 201

    response = api_client.get("/assets/API-DB-01")

    assert response.status_code == 200
    assert response.json() == payload


# =============================================================================
# ASSET VULNERABILITY RETRIEVAL API TESTS
# =============================================================================


# Verify that the API returns an asset and its assigned vulnerabilities.
def test_get_asset_vulnerabilities_success(
    api_client: TestClient,
) -> None:
    """
    Verify successful retrieval of an asset's assigned vulnerabilities.

    Create an asset and vulnerability through their respective API
    endpoints and establish an association between the records.

    Retrieve the asset's vulnerability collection through an HTTP
    GET request.

    Confirm that the response returns HTTP 200, identifies the
    correct asset, and contains the expected vulnerability record.
    """
    asset_payload = {
        "hostname": "API-WEB-02",
        "ip_address": "192.168.1.110",
        "criticality": "HIGH",
    }
    vulnerability_payload = {
        "cve_id": "CVE-2026-12345",
        "description": "Test API vulnerability",
        "severity": "HIGH",
    }
    asset_create_response = api_client.post("/assets", json=asset_payload)
    vulnerability_create_response = api_client.post(
        "/vulnerabilities", json=vulnerability_payload,
    )

    assert asset_create_response.status_code == 201
    assert vulnerability_create_response.status_code == 201

    # Associate the vulnerability with the existing asset.
    association_response = api_client.post(
        "/assets/API-WEB-02/vulnerabilities/CVE-2026-12345"
    )
    assert association_response.status_code == 201

    asset_vulnerabilities_response = api_client.get(
        "/assets/API-WEB-02/vulnerabilities",
    )
    assert asset_vulnerabilities_response.status_code == 200

    data = asset_vulnerabilities_response.json()

    assert data["hostname"] == "API-WEB-02"
    assert len(data["vulnerabilities"]) == 1
    assert data["vulnerabilities"][0]["cve_id"] == "CVE-2026-12345"
    assert data["vulnerabilities"][0]["description"] == "Test API vulnerability"
    assert data["vulnerabilities"][0]["severity"] == "HIGH"


# Verify that an asset without vulnerabilities returns an empty collection.
def test_get_asset_vulnerabilities_empty(
    api_client: TestClient,
) -> None:
    """
    Verify retrieval of an asset without assigned vulnerabilities.

    Create an asset through the API without registering or
    associating any vulnerability records.

    Retrieve the asset's vulnerability collection using an HTTP
    GET request.

    Confirm that the endpoint returns HTTP 200, includes the
    correct hostname, and provides an empty vulnerability list.
    """
    asset_payload = {
        "hostname": "API-CLEAN-01",
        "ip_address": "192.168.1.120",
        "criticality": "LOW",
    }
    asset_response = api_client.post("/assets", json=asset_payload)
    assert asset_response.status_code == 201

    asset_vulnerabilities_response = api_client.get(
        "/assets/API-CLEAN-01/vulnerabilities",
    )
    assert asset_vulnerabilities_response.status_code == 200

    data = asset_vulnerabilities_response.json()
    assert data["hostname"] == "API-CLEAN-01"
    assert data["vulnerabilities"] == []


# Verify that retrieving vulnerabilities for a missing asset returns HTTP 404.
def test_get_asset_vulnerabilities_missing(
    api_client: TestClient,
) -> None:
    """
    Verify that vulnerability retrieval rejects nonexistent assets.

    Request the vulnerability collection for an asset hostname
    that does not exist in the test database.

    Confirm that the endpoint returns HTTP 404 Not Found
    and provides the expected error message in the response body.
    """
    asset_response = api_client.get(
        "/assets/MISSING-SERVER/vulnerabilities",
    )

    assert asset_response.status_code == 404
    assert asset_response.json() == {
        "detail": "Asset 'MISSING-SERVER' does not exist."
    }


# Verify that the API returns all vulnerabilities assigned to an asset.
def test_get_asset_vulnerabilities_multiple(
    api_client: TestClient,
) -> None:
    """
    Verify retrieval of multiple vulnerabilities assigned to one asset.

    Create an asset and two distinct vulnerabilities through the API.

    Associate both vulnerabilities with the same asset and retrieve
    its complete vulnerability collection.

    Confirm that HTTP 200 is returned and that both expected CVE
    identifiers appear without duplicate records.

    Verify that each vulnerability retains its expected description
    and severity classification in the serialized API response.
    """
    asset_payload = {
        "hostname": "API-MULTI-01",
        "ip_address": "192.168.1.130",
        "criticality": "CRITICAL",
    }
    vulnerability_1_payload = {
        "cve_id": "CVE-2026-11111",
        "description": "First test vulnerability",
        "severity": "HIGH",
    }
    vulnerability_2_payload = {
        "cve_id": "CVE-2026-22222",
        "description": "Second test vulnerability",
        "severity": "MEDIUM",
    }
    asset_response = api_client.post("/assets", json=asset_payload)
    vulnerability_1_response = api_client.post(
        "/vulnerabilities", json=vulnerability_1_payload,
    )
    vulnerability_2_response = api_client.post(
        "/vulnerabilities", json=vulnerability_2_payload,
    )

    assert asset_response.status_code == 201
    assert vulnerability_1_response.status_code == 201
    assert vulnerability_2_response.status_code == 201

    association_1_response = api_client.post(
        "/assets/API-MULTI-01/vulnerabilities/CVE-2026-11111",
    )
    association_2_response = api_client.post(
        "/assets/API-MULTI-01/vulnerabilities/CVE-2026-22222",
    )

    assert association_1_response.status_code == 201
    assert association_2_response.status_code == 201

    asset_vulnerabilities_response = api_client.get(
        "/assets/API-MULTI-01/vulnerabilities",
    )
    assert asset_vulnerabilities_response.status_code == 200

    data = asset_vulnerabilities_response.json()

    assert data["hostname"] == "API-MULTI-01"
    assert len(data["vulnerabilities"]) == 2

    returned_cve_ids = {
        vulnerability["cve_id"]
        for vulnerability in data["vulnerabilities"]
    }
    assert returned_cve_ids == {
        "CVE-2026-11111",
        "CVE-2026-22222",
    }

    # Organize returned vulnerabilities by CVE identifier for attribute validation.
    returned_vulnerabilities = {
        vulnerability["cve_id"]: vulnerability
        for vulnerability in data["vulnerabilities"]
    }
    assert (
        returned_vulnerabilities["CVE-2026-11111"]["description"]
        == "First test vulnerability"
    )
    assert (
        returned_vulnerabilities["CVE-2026-11111"]["severity"]
        == "HIGH"
    )
    assert (
        returned_vulnerabilities["CVE-2026-22222"]["description"]
        == "Second test vulnerability"
    )
    assert (
        returned_vulnerabilities["CVE-2026-22222"]["severity"]
        == "MEDIUM"
    )


# Verify that multiple assets can retrieve a shared vulnerability.
def test_get_shared_vulnerability_across_assets(
    api_client: TestClient,
) -> None:
    """
    Verify API retrieval of a vulnerability shared by multiple assets.

    Create two distinct assets and one vulnerability through the API.

    Associate the same vulnerability with both assets and retrieve
    each asset's vulnerability collection independently.

    Confirm that both requests return HTTP 200 and that each
    response contains the shared vulnerability exactly once.
    """
    asset_1_payload = {
        "hostname": "API-WEB-03",
        "ip_address": "192.168.1.140",
        "criticality": "HIGH",
    }
    asset_2_payload = {
        "hostname": "API-DB-03",
        "ip_address": "192.168.1.150",
        "criticality": "CRITICAL",
    }
    vulnerability_payload = {
        "cve_id": "CVE-2026-33333",
        "description": "Shared test vulnerability",
        "severity": "HIGH",
    }
    asset_1_response = api_client.post("/assets", json=asset_1_payload)
    asset_2_response = api_client.post("/assets", json=asset_2_payload)
    vulnerability_response = api_client.post(
        "/vulnerabilities", json=vulnerability_payload,
    )

    assert asset_1_response.status_code == 201
    assert asset_2_response.status_code == 201
    assert vulnerability_response.status_code == 201

    asset_1_association_response = api_client.post(
        "/assets/API-WEB-03/vulnerabilities/CVE-2026-33333",
    )
    asset_2_association_response = api_client.post(
        "/assets/API-DB-03/vulnerabilities/CVE-2026-33333",
    )

    assert asset_1_association_response.status_code == 201
    assert asset_2_association_response.status_code == 201

    asset_1_vulnerabilities_response = api_client.get(
        "/assets/API-WEB-03/vulnerabilities",
    )
    asset_2_vulnerabilities_response = api_client.get(
        "/assets/API-DB-03/vulnerabilities",
    )

    assert asset_1_vulnerabilities_response.status_code == 200
    assert asset_2_vulnerabilities_response.status_code == 200

    web_data = asset_1_vulnerabilities_response.json()
    db_data = asset_2_vulnerabilities_response.json()

    assert web_data["hostname"] == "API-WEB-03"
    assert db_data["hostname"] == "API-DB-03"
    assert len(web_data["vulnerabilities"]) == 1
    assert len(db_data["vulnerabilities"]) == 1
    assert web_data["vulnerabilities"][0]["cve_id"] == "CVE-2026-33333"
    assert db_data["vulnerabilities"][0]["cve_id"] == "CVE-2026-33333"