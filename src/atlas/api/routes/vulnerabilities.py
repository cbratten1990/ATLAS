"""
Vulnerability management endpoints for the ATLAS Security API.

This module defines HTTP routes for managing vulnerability records
stored in the ATLAS database.

Responsibilities:
    - Register new vulnerability records.
    - Retrieve individual vulnerability records.
    - List registered vulnerabilities with optional severity filtering.
    - Update vulnerability severity classifications.
    - Delete vulnerability records.
    - Validate incoming requests using Pydantic schemas.
    - Validate CVE identifiers supplied through URL path parameters.
    - Convert database records into structured API responses.
    - Handle missing and duplicate vulnerability records.
    - Use dependency injection for database session management.

CVE identifiers are validated for structural format but are not
independently verified against external vulnerability databases.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from atlas.api.dependencies import get_db_session
from atlas.api.parameters import CveIdPath
from atlas.api.schemas import (
    VulnerabilityCreate,
    VulnerabilityResponse,
    VulnerabilitySeverityUpdate,
)
from atlas.database import VulnerabilityRecord
from atlas.repositories import VulnerabilityRepository

# =============================================================================
# VULNERABILITY ROUTER CONFIGURATION
# =============================================================================

# Group vulnerability-related HTTP endpoints under a shared URL prefix.
router = APIRouter(
    prefix="/vulnerabilities",
    tags=["Vulnerabilities"],
)


# Define a reusable type annotation for injected database sessions.
DatabaseSession = Annotated[
    Session,
    Depends(get_db_session),
]


# =============================================================================
# VULNERABILITY CREATION ENDPOINTS
# =============================================================================


# Register a new vulnerability in the ATLAS database.
@router.post(
    "",
    response_model=VulnerabilityResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_vulnerability(
    vulnerability_data: VulnerabilityCreate,
    session: DatabaseSession,
) -> VulnerabilityResponse:
    """
    Register a new vulnerability in the ATLAS database.

    Validate incoming vulnerability data using VulnerabilityCreate.

    Check whether the CVE identifier already exists and return HTTP 409
    when a duplicate vulnerability is detected.

    Create a SQLAlchemy VulnerabilityRecord using the validated
    request data and persist it through VulnerabilityRepository.

    Return the created vulnerability using VulnerabilityResponse
    with HTTP 201 Created.
    """

    repository = VulnerabilityRepository(session=session)
    vulnerability = repository.get_vulnerability(vulnerability_data.cve_id)
    if vulnerability is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Vulnerability '{vulnerability_data.cve_id}' already exists.",
        )

    new_vulnerability = VulnerabilityRecord(
        cve_id=vulnerability_data.cve_id,
        description=vulnerability_data.description,
        severity=vulnerability_data.severity,
    )
    repository.add_vulnerability(new_vulnerability)

    return VulnerabilityResponse.model_validate(new_vulnerability)


# =============================================================================
# VULNERABILITY RETRIEVAL ENDPOINTS
# =============================================================================


# Retrieve all registered vulnerabilities from the ATLAS database.
@router.get(
    "",
    response_model=list[VulnerabilityResponse],
)
def list_vulnerabilities(
    session: DatabaseSession,
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None,
) -> list[VulnerabilityResponse]:
    """
    Retrieve vulnerabilities registered in ATLAS.

    Accept an optional severity query parameter to filter vulnerability
    records by LOW, MEDIUM, HIGH, or CRITICAL classification.

    When no severity filter is provided, retrieve all vulnerabilities.
    Otherwise, retrieve only records matching the requested severity.

    Use VulnerabilityRepository to query persistent storage and return
    results ordered by CVE identifier.

    Convert each SQLAlchemy VulnerabilityRecord into a
    VulnerabilityResponse using Pydantic validation.

    Return an empty list when no vulnerabilities match the query.
    """

    repository = VulnerabilityRepository(session=session)
    if severity is None:
        vulnerabilities = repository.get_all_vulnerabilities()
    else:
        vulnerabilities = repository.get_vulnerabilities_by_severity(severity)

    return [
        VulnerabilityResponse.model_validate(vulnerability)
        for vulnerability in vulnerabilities
    ]


# Retrieve an individual vulnerability using its CVE identifier.
@router.get(
    "/{cve_id}",
    response_model=VulnerabilityResponse,
)
def get_vulnerability(
    cve_id: CveIdPath,
    session: DatabaseSession,
) -> VulnerabilityResponse:
    """
    Retrieve a vulnerability from the ATLAS database.

    Accept a CVE identifier from the URL path and use
    VulnerabilityRepository to locate the corresponding record.

    Return the vulnerability using VulnerabilityResponse when found.

    Raise HTTP 404 Not Found when the requested CVE identifier
    does not exist in persistent storage.
    """

    repository = VulnerabilityRepository(session=session)
    vulnerability = repository.get_vulnerability(cve_id)
    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability '{cve_id}' not found.",
        )

    return VulnerabilityResponse.model_validate(vulnerability)


# =============================================================================
# VULNERABILITY UPDATE ENDPOINTS
# =============================================================================


# Update the severity classification of an existing vulnerability.
@router.patch(
    "/{cve_id}",
    response_model=VulnerabilityResponse,
)
def update_vulnerability_severity(
    cve_id: CveIdPath,
    update_data: VulnerabilitySeverityUpdate,
    session: DatabaseSession,
) -> VulnerabilityResponse:
    """
    Update the severity classification of an existing vulnerability.

    Accept a CVE identifier from the URL path and a validated
    severity classification from the HTTP request body.

    Use VulnerabilityRepository to update the corresponding
    vulnerability record in persistent storage.

    Return the updated vulnerability using VulnerabilityResponse.

    Raise HTTP 404 Not Found when the specified vulnerability
    does not exist in the database.
    """

    repository = VulnerabilityRepository(session=session)
    vulnerability = repository.update_vulnerability_severity(
        cve_id, update_data.severity
    )
    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability '{cve_id}' does not exist.",
        )

    return VulnerabilityResponse.model_validate(vulnerability)


# =============================================================================
# VULNERABILITY DELETION ENDPOINTS
# =============================================================================


# Delete an existing vulnerability record using its CVE identifier.
@router.delete(
    "/{cve_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_vulnerability(
    cve_id: CveIdPath,
    session: DatabaseSession,
) -> None:
    """
    Delete an existing vulnerability from the ATLAS database.

    Accept a CVE identifier from the URL path and use
    VulnerabilityRepository to remove the corresponding record
    from persistent storage.

    Return HTTP 204 No Content when deletion succeeds.

    Raise HTTP 404 Not Found when the requested vulnerability
    does not exist in the database.
    """

    repository = VulnerabilityRepository(session=session)
    deleted = repository.delete_vulnerability(cve_id)

    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability '{cve_id}' does not exist.",
        )
