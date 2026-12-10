"""
Automated security regression tests for the ATLAS REST API.

Verify cross-origin resource sharing restrictions, input validation
controls, and response information exposure.

Ensure that approved frontend origins can communicate with the API
without introducing unnecessarily permissive access policies.

Coverage:
    - Approved and unapproved frontend origins.
    - Approved and unapproved HTTP methods.
    - Approved and unapproved request headers.
    - Cross-origin credential restrictions.
    - Minimal health endpoint information disclosure.
    - Asset input length restrictions.
    - Unexpected asset request field rejection.
    - Database integrity following rejected requests.
    - Vulnerability input length restrictions.
    - ASCII-only CVE identifier validation.
    - Unexpected vulnerability request field rejection.
    - Asset hostname path parameter restrictions.
    - CVE identifier path parameter restrictions.
    - Classification query parameter validation.
    - Strict textual IP address input validation.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from atlas.api.main import app
from atlas.database import AssetRecord, VulnerabilityRecord

# =============================================================================
# SECURITY TEST CONFIGURATION
# =============================================================================

# Define approved and unapproved origins for security testing.
APPROVED_ORIGIN: str = "http://localhost:5173"
UNAPPROVED_ORIGIN: str = "https://untrusted.example"

# =============================================================================
# SECURITY TEST FIXTURES
# =============================================================================


# Provide an isolated HTTP client for API security testing.
@pytest.fixture
def security_client() -> TestClient:
    """
    Create a test client for verifying ATLAS security configuration.

    Returns:
        TestClient: HTTP client connected to the ATLAS application.
    """
    return TestClient(app)


# =============================================================================
# CORS ORIGIN SECURITY TESTS
# =============================================================================


# Verify that approved frontend origins receive cross-origin permission.
@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
)
def test_cors_allows_approved_origins(
    security_client: TestClient,
    origin: str,
) -> None:
    """Verify that approved local frontend origins receive CORS headers."""
    response = security_client.get(
        "/health",
        headers={"Origin": origin},
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin


# Verify that unapproved origins do not receive cross-origin permission.
def test_cors_rejects_unapproved_origin(
    security_client: TestClient,
) -> None:
    """Verify that unapproved origins do not receive CORS permission."""
    response = security_client.get(
        "/health",
        headers={"Origin": UNAPPROVED_ORIGIN},
    )

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


# =============================================================================
# CORS PREFLIGHT SECURITY TESTS
# =============================================================================


# Verify that approved methods and request headers pass preflight validation.
def test_cors_allows_approved_preflight(
    security_client: TestClient,
) -> None:
    """Verify that approved frontend requests pass CORS preflight checks."""
    response = security_client.options(
        "/assets",
        headers={
            "Origin": APPROVED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == APPROVED_ORIGIN

    allowed_methods: set[str] = {
        method.strip()
        for method in response.headers["access-control-allow-methods"].split(",")
    }

    assert allowed_methods == {"GET", "POST", "PATCH", "DELETE"}

    allowed_headers: set[str] = {
        header.strip().lower()
        for header in response.headers["access-control-allow-headers"].split(",")
    }

    assert "content-type" in allowed_headers


# Verify that unapproved HTTP methods fail preflight validation.
def test_cors_rejects_unapproved_method(
    security_client: TestClient,
) -> None:
    """Verify that an unapproved HTTP method fails CORS preflight checks."""
    response = security_client.options(
        "/assets",
        headers={
            "Origin": APPROVED_ORIGIN,
            "Access-Control-Request-Method": "PUT",
        },
    )

    assert response.status_code == 400


# Verify that unapproved request headers fail preflight validation.
def test_cors_rejects_unapproved_header(
    security_client: TestClient,
) -> None:
    """Verify that unauthorized custom headers fail preflight validation."""
    response = security_client.options(
        "/assets",
        headers={
            "Origin": APPROVED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-Unapproved-Header",
        },
    )

    assert response.status_code == 400


# =============================================================================
# CORS CREDENTIAL SECURITY TESTS
# =============================================================================


# Verify that cross-origin credential sharing remains disabled.
def test_cors_does_not_allow_credentials(
    security_client: TestClient,
) -> None:
    """Verify that approved origins do not receive credential permission."""
    response = security_client.options(
        "/assets",
        headers={
            "Origin": APPROVED_ORIGIN,
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 200
    assert "access-control-allow-credentials" not in response.headers


# =============================================================================
# HEALTH ENDPOINT SECURITY TESTS
# =============================================================================


# Verify that the health endpoint exposes only its intended status.
def test_health_endpoint_limits_information_disclosure(
    security_client: TestClient,
) -> None:
    """Verify that the health response contains only operational status."""
    response = security_client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


# =============================================================================
# ASSET INPUT VALIDATION SECURITY TESTS
# =============================================================================


# Verify that hostnames at the maximum supported length are accepted.
def test_asset_creation_accepts_maximum_hostname_length(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that an asset hostname at the supported length limit is accepted.

    Submit a hostname containing exactly 253 characters and confirm
    that the API successfully creates and persists the asset.
    """
    hostname: str = "A" * 253

    payload: dict[str, str] = {
        "hostname": hostname,
        "ip_address": "192.168.1.100",
        "criticality": "HIGH",
    }

    response = api_client.post("/assets", json=payload)

    assert response.status_code == 201
    assert response.json()["hostname"] == hostname

    stored_asset: AssetRecord | None = db_session.get(
        AssetRecord,
        hostname,
    )

    assert stored_asset is not None
    assert stored_asset.hostname == hostname


# Verify that oversized hostnames are rejected before database storage.
def test_asset_creation_rejects_oversized_hostname(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that hostnames exceeding the supported length are rejected.

    Submit a hostname containing 254 characters and confirm that
    request validation prevents the asset from being persisted.
    """
    hostname: str = "A" * 254

    payload: dict[str, str] = {
        "hostname": hostname,
        "ip_address": "192.168.1.101",
        "criticality": "HIGH",
    }

    response = api_client.post("/assets", json=payload)

    assert response.status_code == 422

    assert any(
        error["type"] == "string_too_long" and error["loc"] == ["body", "hostname"]
        for error in response.json()["detail"]
    )

    stored_asset: AssetRecord | None = db_session.get(
        AssetRecord,
        hostname,
    )

    assert stored_asset is None


# Verify that unexpected asset creation fields are explicitly rejected.
def test_asset_creation_rejects_unexpected_fields(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that unexpected fields cause asset creation to fail.

    Submit otherwise valid asset information containing an unsupported
    field and confirm that no asset record is persisted.
    """
    hostname: str = "SECURITY-CREATE-TEST"

    payload: dict[str, str | bool] = {
        "hostname": hostname,
        "ip_address": "192.168.1.102",
        "criticality": "HIGH",
        "is_admin": True,
    }

    response = api_client.post("/assets", json=payload)

    assert response.status_code == 422

    assert any(
        error["type"] == "extra_forbidden" and error["loc"] == ["body", "is_admin"]
        for error in response.json()["detail"]
    )

    stored_asset: AssetRecord | None = db_session.get(
        AssetRecord,
        hostname,
    )

    assert stored_asset is None


# Verify that unexpected update fields cannot modify an existing asset.
def test_asset_update_rejects_unexpected_fields(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that unexpected fields cause asset updates to fail.

    Create an asset and submit a criticality update containing an
    unsupported field. Confirm that validation rejects the request
    and preserves the original database values.
    """
    hostname: str = "SECURITY-UPDATE-TEST"
    original_ip_address: str = "192.168.1.103"
    original_criticality: str = "HIGH"

    asset: AssetRecord = AssetRecord(
        hostname=hostname,
        ip_address=original_ip_address,
        criticality=original_criticality,
    )

    db_session.add(asset)
    db_session.commit()

    payload: dict[str, str] = {
        "criticality": "LOW",
        "ip_address": "192.168.1.200",
    }

    response = api_client.patch(
        f"/assets/{hostname}",
        json=payload,
    )

    assert response.status_code == 422

    assert any(
        error["type"] == "extra_forbidden" and error["loc"] == ["body", "ip_address"]
        for error in response.json()["detail"]
    )

    db_session.expire_all()

    stored_asset: AssetRecord | None = db_session.get(
        AssetRecord,
        hostname,
    )

    assert stored_asset is not None
    assert stored_asset.criticality == original_criticality
    assert stored_asset.ip_address == original_ip_address


# =============================================================================
# VULNERABILITY INPUT VALIDATION SECURITY TESTS
# =============================================================================


# Verify vulnerability description length boundaries.
@pytest.mark.parametrize(
    ("description_length", "expected_status"),
    [
        (4096, 201),
        (4097, 422),
    ],
)
def test_vulnerability_description_length_boundary(
    api_client: TestClient,
    db_session: Session,
    description_length: int,
    expected_status: int,
) -> None:
    """
    Verify that vulnerability descriptions respect the supported length limit.

    Accept descriptions containing exactly 4096 characters and reject
    descriptions exceeding that limit.

    Confirm that only valid vulnerability records are persisted.
    """
    cve_id: str = "CVE-2026-90001"
    description: str = "A" * description_length

    payload: dict[str, str] = {
        "cve_id": cve_id,
        "description": description,
        "severity": "HIGH",
    }

    response = api_client.post("/vulnerabilities", json=payload)

    assert response.status_code == expected_status

    stored_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord,
        cve_id,
    )

    if expected_status == 201:
        assert response.json()["description"] == description
        assert stored_vulnerability is not None
        assert stored_vulnerability.description == description
    else:
        assert any(
            error["type"] == "string_too_long"
            and error["loc"] == ["body", "description"]
            for error in response.json()["detail"]
        )

        assert stored_vulnerability is None


# Verify CVE identifier length boundaries.
@pytest.mark.parametrize(
    ("identifier_length", "expected_status"),
    [
        (32, 201),
        (33, 422),
    ],
)
def test_vulnerability_cve_id_length_boundary(
    api_client: TestClient,
    db_session: Session,
    identifier_length: int,
    expected_status: int,
) -> None:
    """
    Verify that CVE identifiers respect the supported length limit.

    Construct structurally valid CVE identifiers at and beyond
    the maximum supported identifier length.

    Confirm that oversized identifiers are not persisted.
    """
    prefix: str = "CVE-2026-"
    cve_id: str = prefix + ("1" * (identifier_length - len(prefix)))

    payload: dict[str, str] = {
        "cve_id": cve_id,
        "description": "CVE identifier length boundary test.",
        "severity": "HIGH",
    }

    response = api_client.post("/vulnerabilities", json=payload)

    assert response.status_code == expected_status

    stored_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord,
        cve_id,
    )

    if expected_status == 201:
        assert response.json()["cve_id"] == cve_id
        assert stored_vulnerability is not None
        assert stored_vulnerability.cve_id == cve_id
    else:
        assert any(
            error["type"] == "string_too_long" and error["loc"] == ["body", "cve_id"]
            for error in response.json()["detail"]
        )

        assert stored_vulnerability is None


# Verify that CVE identifiers containing Unicode digits are rejected.
def test_vulnerability_creation_rejects_unicode_cve_digits(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that CVE identifiers accept only ASCII decimal digits.

    Submit an identifier containing Arabic-Indic digits and confirm
    that structural validation prevents database persistence.
    """
    cve_id: str = "CVE-2026-\u0661\u0662\u0663\u0664"

    payload: dict[str, str] = {
        "cve_id": cve_id,
        "description": "Unicode identifier validation test.",
        "severity": "HIGH",
    }

    response = api_client.post("/vulnerabilities", json=payload)

    assert response.status_code == 422

    assert any(
        error["type"] == "string_pattern_mismatch"
        and error["loc"] == ["body", "cve_id"]
        for error in response.json()["detail"]
    )

    stored_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord,
        cve_id,
    )

    assert stored_vulnerability is None


# Verify that unexpected vulnerability creation fields are rejected.
def test_vulnerability_creation_rejects_unexpected_fields(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that unexpected fields cause vulnerability creation to fail.

    Submit otherwise valid vulnerability information containing an
    unsupported field and confirm that no record is persisted.
    """
    cve_id: str = "CVE-2026-90002"

    payload: dict[str, str | int] = {
        "cve_id": cve_id,
        "description": "Unexpected creation field test.",
        "severity": "HIGH",
        "risk_score": 16,
    }

    response = api_client.post("/vulnerabilities", json=payload)

    assert response.status_code == 422

    assert any(
        error["type"] == "extra_forbidden" and error["loc"] == ["body", "risk_score"]
        for error in response.json()["detail"]
    )

    stored_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord,
        cve_id,
    )

    assert stored_vulnerability is None


# Verify that unexpected update fields cannot modify a vulnerability.
def test_vulnerability_update_rejects_unexpected_fields(
    api_client: TestClient,
    db_session: Session,
) -> None:
    """
    Verify that unexpected fields cause vulnerability updates to fail.

    Submit a severity update containing an unsupported description
    field and confirm that the original database values are preserved.
    """
    cve_id: str = "CVE-2026-90003"
    original_description: str = "Original vulnerability description."
    original_severity: str = "HIGH"

    vulnerability: VulnerabilityRecord = VulnerabilityRecord(
        cve_id=cve_id,
        description=original_description,
        severity=original_severity,
    )

    db_session.add(vulnerability)
    db_session.commit()

    payload: dict[str, str] = {
        "severity": "LOW",
        "description": "Unauthorized description modification.",
    }

    response = api_client.patch(
        f"/vulnerabilities/{cve_id}",
        json=payload,
    )

    assert response.status_code == 422

    assert any(
        error["type"] == "extra_forbidden" and error["loc"] == ["body", "description"]
        for error in response.json()["detail"]
    )

    db_session.expire_all()

    stored_vulnerability: VulnerabilityRecord | None = db_session.get(
        VulnerabilityRecord,
        cve_id,
    )

    assert stored_vulnerability is not None
    assert stored_vulnerability.description == original_description
    assert stored_vulnerability.severity == original_severity


# =============================================================================
# ASSET PATH PARAMETER SECURITY TESTS
# =============================================================================


# Verify hostname length restrictions across asset-related endpoints.
@pytest.mark.parametrize(
    ("method", "path_template", "payload"),
    [
        ("GET", "/assets/{hostname}", None),
        ("PATCH", "/assets/{hostname}", {"criticality": "LOW"}),
        ("DELETE", "/assets/{hostname}", None),
        ("GET", "/assets/{hostname}/vulnerabilities", None),
        ("POST", "/assets/{hostname}/vulnerabilities/CVE-2026-90001", None),
        ("DELETE", "/assets/{hostname}/vulnerabilities/CVE-2026-90001", None),
        ("GET", "/risk/assets/{hostname}", None),
    ],
)
def test_asset_endpoints_reject_oversized_hostname(
    api_client: TestClient,
    method: str,
    path_template: str,
    payload: dict[str, str] | None,
) -> None:
    """
    Verify that asset-related endpoints reject oversized hostnames.

    Submit a hostname exceeding the supported 253-character limit
    to asset management, association management, and risk endpoints.

    Confirm that each endpoint enforces the shared hostname path
    parameter validation requirements.
    """
    hostname: str = "A" * 254
    path: str = path_template.format(hostname=hostname)

    response = api_client.request(
        method=method,
        url=path,
        json=payload,
    )

    assert response.status_code == 422

    assert any(
        error["type"] == "string_too_long" and error["loc"] == ["path", "hostname"]
        for error in response.json()["detail"]
    )


# =============================================================================
# VULNERABILITY PATH PARAMETER SECURITY TESTS
# =============================================================================


# Verify CVE format and length restrictions across relevant endpoints.
@pytest.mark.parametrize(
    ("method", "path_template", "payload"),
    [
        ("GET", "/vulnerabilities/{cve_id}", None),
        ("PATCH", "/vulnerabilities/{cve_id}", {"severity": "LOW"}),
        ("DELETE", "/vulnerabilities/{cve_id}", None),
        ("POST", "/assets/SECURITY-TEST/vulnerabilities/{cve_id}", None),
        ("DELETE", "/assets/SECURITY-TEST/vulnerabilities/{cve_id}", None),
    ],
)
@pytest.mark.parametrize(
    ("cve_id", "expected_error"),
    [
        ("INVALID-CVE", "string_pattern_mismatch"),
        ("CVE-2026-" + ("1" * 24), "string_too_long"),
    ],
)
def test_vulnerability_endpoints_reject_invalid_cve_id(
    api_client: TestClient,
    method: str,
    path_template: str,
    payload: dict[str, str] | None,
    cve_id: str,
    expected_error: str,
) -> None:
    """
    Verify that vulnerability endpoints reject invalid CVE identifiers.

    Submit malformed and oversized CVE identifiers to vulnerability
    management and asset-vulnerability association endpoints.

    Confirm that each endpoint enforces the shared CVE identifier
    path parameter validation requirements.
    """
    path: str = path_template.format(cve_id=cve_id)

    response = api_client.request(
        method=method,
        url=path,
        json=payload,
    )

    assert response.status_code == 422

    assert any(
        error["type"] == expected_error and error["loc"] == ["path", "cve_id"]
        for error in response.json()["detail"]
    )


# =============================================================================
# QUERY PARAMETER SECURITY TESTS
# =============================================================================


# Verify that inventory filters reject unsupported classifications.
@pytest.mark.parametrize(
    ("endpoint", "parameter"),
    [
        ("/assets", "criticality"),
        ("/vulnerabilities", "severity"),
    ],
)
def test_inventory_endpoints_reject_invalid_classification_filter(
    api_client: TestClient,
    endpoint: str,
    parameter: str,
) -> None:
    """
    Verify that inventory filters reject unsupported classifications.

    Submit an invalid classification value to asset and vulnerability
    inventory endpoints.

    Confirm that query parameter validation rejects unsupported
    values before normal inventory retrieval occurs.
    """
    query_parameters: dict[str, str] = {
        parameter: "INVALID",
    }

    response = api_client.get(
        endpoint,
        params=query_parameters,
    )

    assert response.status_code == 422

    assert any(
        error["type"] == "literal_error" and error["loc"] == ["query", parameter]
        for error in response.json()["detail"]
    )


# =============================================================================
# IP ADDRESS INPUT SECURITY TESTS
# =============================================================================


# Verify that unsupported IP address input types are rejected.
@pytest.mark.parametrize(
    "ip_address",
    [
        3232235786,
        1,
        True,
        False,
        1.5,
        None,
        [],
        {},
    ],
)
def test_asset_creation_rejects_non_string_ip_addresses(
    api_client: TestClient,
    db_session: Session,
    ip_address: object,
) -> None:
    """
    Verify that asset creation requires textual IP address input.

    Submit unsupported input types, including integers and booleans
    that could otherwise be converted into valid IP addresses.

    Confirm that invalid requests are rejected and that no asset
    records are persisted.
    """
    hostname: str = "SECURITY-IP-TYPE-TEST"

    payload: dict[str, object] = {
        "hostname": hostname,
        "ip_address": ip_address,
        "criticality": "HIGH",
    }

    response = api_client.post("/assets", json=payload)

    assert response.status_code == 422

    assert any(
        error["type"] == "value_error"
        and error["loc"] == ["body", "ip_address"]
        and "IP address must be provided as a string." in error["msg"]
        for error in response.json()["detail"]
    )

    stored_asset: AssetRecord | None = db_session.get(
        AssetRecord,
        hostname,
    )

    assert stored_asset is None


# Verify that valid textual IPv4 and IPv6 addresses remain supported.
@pytest.mark.parametrize(
    "ip_address",
    [
        "192.168.1.10",
        "2001:db8::1",
    ],
)
def test_asset_creation_accepts_textual_ip_addresses(
    api_client: TestClient,
    db_session: Session,
    ip_address: str,
) -> None:
    """
    Verify that strict input validation preserves IPv4 and IPv6 support.

    Submit valid textual IP addresses and confirm that the API
    successfully creates and persists the corresponding asset records.
    """
    hostname: str = "SECURITY-IP-VALID-TEST"

    payload: dict[str, str] = {
        "hostname": hostname,
        "ip_address": ip_address,
        "criticality": "HIGH",
    }

    response = api_client.post("/assets", json=payload)

    assert response.status_code == 201
    assert response.json()["ip_address"] == ip_address

    stored_asset: AssetRecord | None = db_session.get(
        AssetRecord,
        hostname,
    )

    assert stored_asset is not None
    assert stored_asset.ip_address == ip_address
