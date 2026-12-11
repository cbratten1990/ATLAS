"""
Asset management endpoints for the ATLAS Security API.

This module defines HTTP routes for managing infrastructure assets
and their associated vulnerability records in persistent storage.

Responsibilities:
    - Register, retrieve, update, and delete asset inventory records.
    - List registered assets with optional criticality filtering.
    - Retrieve vulnerabilities associated with individual assets.
    - Create and remove asset-vulnerability associations.
    - Validate incoming requests using Pydantic schemas.
    - Validate shared URL path parameters.
    - Convert repository results into structured HTTP responses.
    - Handle missing records and duplicate associations.
    - Use dependency injection for database session management.
"""

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from atlas.api.dependencies import get_db_session
from atlas.api.parameters import CveIdPath, HostnamePath
from atlas.api.schemas import (
    AssetCreate,
    AssetCriticalityUpdate,
    AssetResponse,
    AssetVulnerabilitiesResponse,
)
from atlas.database import AssetRecord
from atlas.repositories import AssetRepository, VulnerabilityRepository

# =============================================================================
# ASSET ROUTER CONFIGURATION
# =============================================================================

# Group asset-related HTTP endpoints under the /assets URL prefix.
router = APIRouter(
    prefix="/assets",
    tags=["Assets"],
)

# Define a reusable type annotation for injected database sessions.
DatabaseSession = Annotated[
    Session,
    Depends(get_db_session),
]


# =============================================================================
# ASSET RETRIEVAL ENDPOINTS
# =============================================================================


# Retrieve the asset inventory, optionally filtered by criticality.
@router.get("", response_model=list[AssetResponse])
def list_assets(
    session: DatabaseSession,
    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None,
) -> list[AssetResponse]:
    """
    Retrieve assets from the ATLAS inventory.

    Optionally filter results by criticality classification.
    Return an empty list when no matching assets exist.
    """
    repository = AssetRepository(session=session)

    if criticality is None:
        assets = repository.get_all_assets()
    else:
        assets = repository.get_assets_by_criticality(criticality)

    return [AssetResponse.model_validate(asset) for asset in assets]


# Retrieve a single asset record using its hostname.
@router.get("/{hostname}", response_model=AssetResponse)
def get_asset(
    hostname: HostnamePath,
    session: DatabaseSession,
) -> AssetResponse:
    """
    Retrieve an asset by hostname.

    Raise HTTP 404 when the requested asset does not exist.
    """
    repository = AssetRepository(session=session)
    asset = repository.get_asset(hostname)
    if asset is None:
        raise HTTPException(
            status_code=404,
            detail=f"Asset '{hostname}' not found.",
        )

    return AssetResponse.model_validate(asset)


# =============================================================================
# ASSET CREATION ENDPOINTS
# =============================================================================


# Create a new asset record from validated API request data.
@router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_asset(
    asset_data: AssetCreate,
    session: DatabaseSession,
) -> AssetResponse:
    """
    Create and persist a new asset in the ATLAS database.

    Raise HTTP 409 when an asset with the hostname already exists.
    """
    repository = AssetRepository(session=session)
    if repository.get_asset(asset_data.hostname) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset '{asset_data.hostname}' already exists.",
        )

    new_asset = AssetRecord(
        hostname=asset_data.hostname,
        ip_address=str(asset_data.ip_address),
        criticality=asset_data.criticality,
    )
    repository.add_asset(new_asset)

    return AssetResponse.model_validate(new_asset)


# =============================================================================
# ASSET UPDATE ENDPOINTS
# =============================================================================


# Update the criticality classification of an existing asset.
@router.patch("/{hostname}", response_model=AssetResponse)
def update_asset_criticality(
    hostname: HostnamePath,
    update_data: AssetCriticalityUpdate,
    session: DatabaseSession,
) -> AssetResponse:
    """
    Update the criticality classification of an existing asset.

    Validate the incoming criticality value using the request schema.
    Persist the updated classification through AssetRepository.

    Return the updated asset as an AssetResponse.
    Raise HTTP 404 when the requested hostname does not exist.
    """

    repository = AssetRepository(session=session)
    updated_asset = repository.update_asset_criticality(
        hostname,
        update_data.criticality,
    )
    if updated_asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{hostname}' does not exist.",
        )

    return AssetResponse.model_validate(updated_asset)


# =============================================================================
# ASSET DELETION ENDPOINTS
# =============================================================================


# Delete an existing asset record using its hostname.
@router.delete(
    "/{hostname}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_asset(
    hostname: HostnamePath,
    session: DatabaseSession,
) -> None:
    """
    Delete an existing asset from the ATLAS inventory.

    Use AssetRepository to remove the asset from persistent storage.

    Return HTTP 204 when deletion succeeds.
    Raise HTTP 404 when the requested hostname does not exist.
    """

    repository = AssetRepository(session=session)
    deleted_asset = repository.delete_asset(hostname)
    if not deleted_asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{hostname}' does not exist.",
        )


# =============================================================================
# ASSET VULNERABILITY ASSOCIATION ENDPOINTS
# =============================================================================


# Retrieve the vulnerabilities associated with a specific asset.
@router.get(
    "/{hostname}/vulnerabilities",
    response_model=AssetVulnerabilitiesResponse,
)
def get_asset_vulnerabilities(
    hostname: HostnamePath,
    session: DatabaseSession,
) -> AssetVulnerabilitiesResponse:
    """
    Retrieve vulnerabilities associated with an existing asset.

    Accept an asset hostname from the URL path and use
    AssetRepository to retrieve the asset and its associated
    vulnerability records through an eagerly loaded relationship.

    Serialize the asset hostname and associated vulnerabilities
    into a validated AssetVulnerabilitiesResponse object.

    Return an empty vulnerability collection when the asset exists
    but has no assigned vulnerabilities.

    Raise HTTP 404 Not Found when the requested asset does not exist.
    """

    repository = AssetRepository(session=session)
    asset = repository.get_asset_with_vulnerabilities(hostname)

    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{hostname}' does not exist.",
        )

    return AssetVulnerabilitiesResponse.model_validate(asset)


# =============================================================================
# ASSET VULNERABILITY ASSIGNMENT ENDPOINTS
# =============================================================================


# Associate an existing vulnerability with an existing asset.
@router.post(
    "/{hostname}/vulnerabilities/{cve_id}",
    status_code=status.HTTP_201_CREATED,
)
def assign_asset_vulnerability(
    hostname: HostnamePath,
    cve_id: CveIdPath,
    session: DatabaseSession,
) -> None:
    """
    Assign an existing vulnerability to an existing asset.

    Accept the asset hostname and vulnerability CVE identifier
    from the URL path.

    Verify that both records exist before creating their association.

    Use AssetRepository to persist the asset-vulnerability relationship.

    Return HTTP 201 Created when the association is successfully added.

    Raise HTTP 404 Not Found when either record does not exist.
    Raise HTTP 409 Conflict when the association already exists.
    """

    asset_repository = AssetRepository(session=session)
    vulnerability_repository = VulnerabilityRepository(session=session)
    asset = asset_repository.get_asset(hostname)
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{hostname}' does not exist.",
        )

    vulnerability = vulnerability_repository.get_vulnerability(cve_id)
    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability '{cve_id}' does not exist.",
        )

    assigned = asset_repository.assign_vulnerability(
        hostname=hostname,
        cve_id=cve_id,
    )
    if not assigned:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"The association between '{hostname}' and '{cve_id}' already exists.",
        )


# =============================================================================
# ASSET VULNERABILITY REMOVAL ENDPOINTS
# =============================================================================


# Remove an existing vulnerability association from an asset.
@router.delete(
    "/{hostname}/vulnerabilities/{cve_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def remove_asset_vulnerability(
    hostname: HostnamePath,
    cve_id: CveIdPath,
    session: DatabaseSession,
) -> None:
    """
    Remove a vulnerability association from an existing asset.

    Accept the asset hostname and vulnerability CVE identifier
    from the URL path.

    Verify that both records exist before attempting removal.

    Use AssetRepository to delete the association between the
    asset and vulnerability without deleting either record.

    Return HTTP 204 No Content when the association is removed.

    Raise HTTP 404 Not Found when the asset, vulnerability,
    or requested association does not exist.
    """

    asset_repository = AssetRepository(session=session)
    vulnerability_repository = VulnerabilityRepository(session=session)
    asset = asset_repository.get_asset(hostname)
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{hostname}' does not exist.",
        )

    vulnerability = vulnerability_repository.get_vulnerability(cve_id)
    if vulnerability is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Vulnerability '{cve_id}' does not exist.",
        )

    removed = asset_repository.remove_vulnerability(hostname, cve_id)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Association between '{hostname}' and '{cve_id}' does not exist.",
        )
