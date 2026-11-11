"""
Pydantic request and response schemas for the ATLAS Security API.

This module defines the data structures used to validate incoming
HTTP requests and serialize outgoing API responses.

Responsibilities:
    - Define asset request and response models.
    - Validate API-facing asset data.
    - Support conversion from SQLAlchemy ORM records.

Future functionality:
    - Vulnerability request and response schemas.
    - Asset-vulnerability association schemas.
    - Risk assessment response schemas.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, StringConstraints

# =============================================================================
# ASSET CREATION SCHEMAS
# =============================================================================


# Validate the information required to create an asset.
class AssetCreate(BaseModel):
    """
    Validate asset information submitted through the ATLAS API.

    Require a nonempty hostname, a valid IP address, and a
    supported asset criticality classification.
    """
    
    hostname: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True,
            min_length=1,
        ),
    ]
    ip_address: IPvAnyAddress
    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    

# =============================================================================
# ASSET RESPONSE SCHEMAS
# =============================================================================


# Define the public API representation of a stored asset.
class AssetResponse(BaseModel):
    """
    Represent an asset returned by the ATLAS Security API.

    Support validation from SQLAlchemy ORM attributes.
    """

    hostname: str
    ip_address: str
    criticality: str

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# ASSET UPDATE SCHEMAS
# =============================================================================

# Validate criticality updates submitted through the ATLAS API.
class AssetCriticalityUpdate(BaseModel):
    """
    Validate the information required to update an asset's criticality.

    Restrict criticality values to the supported ATLAS classifications:
    LOW, MEDIUM, HIGH, and CRITICAL.

    This schema is used by the asset update endpoint to validate
    incoming HTTP request bodies before modifying database records.
    """

    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


# =============================================================================
# VULNERABILITY RESPONSE SCHEMAS
# =============================================================================


# Define the public API representation of a stored vulnerability.
class VulnerabilityResponse(BaseModel):
    """
    Represent a vulnerability returned by the ATLAS Security API.

    Expose the CVE identifier, vulnerability description, and
    severity classification to API clients.

    Support validation directly from SQLAlchemy ORM attributes
    using Pydantic's attribute-based model configuration.
    """

    cve_id: str
    description: str
    severity: str

    model_config = ConfigDict(from_attributes=True)


# =============================================================================
# VULNERABILITY CREATION SCHEMAS
# =============================================================================


# Validate vulnerability information submitted through the ATLAS API.
class VulnerabilityCreate(BaseModel):
    """
    Validate the information required to register a new vulnerability.

    Require a nonempty CVE identifier and vulnerability description.
    Restrict severity to the supported ATLAS classifications:
    LOW, MEDIUM, HIGH, and CRITICAL.

    This schema is used by the vulnerability creation endpoint
    to validate incoming HTTP request bodies before database storage.
    """

    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    description: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True,
            min_length=1,
        ),
    ]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


# =============================================================================
# VULNERABILITY UPDATE SCHEMAS
# =============================================================================


# Validate severity updates submitted through the ATLAS API.
class VulnerabilitySeverityUpdate(BaseModel):
    """
    Validate the information required to update vulnerability severity.

    Accept a severity classification submitted in an HTTP PATCH request.

    Restrict severity values to the supported ATLAS classifications:
    LOW, MEDIUM, HIGH, and CRITICAL.

    This schema ensures that invalid severity values are rejected
    before the vulnerability repository modifies database records.
    """

    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


# =============================================================================
# ASSET VULNERABILITY ASSOCIATION SCHEMAS
# =============================================================================


# Represent an asset together with its associated vulnerabilities.
class AssetVulnerabilitiesResponse(BaseModel):
    """
    Represent an asset and its associated vulnerability records.

    Include the asset hostname and a collection of vulnerability
    response objects describing vulnerabilities assigned to the asset.

    Support serialization of SQLAlchemy model relationships into
    structured API responses.
    """

    hostname: str
    vulnerabilities: list[VulnerabilityResponse]

    model_config = ConfigDict(from_attributes=True)