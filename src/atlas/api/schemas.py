"""
Pydantic request and response schemas for the ATLAS Security API.

This module defines the data structures used to validate incoming
HTTP requests and serialize outgoing API responses.

Responsibilities:
    - Define asset request and response models.
    - Define vulnerability request and response models.
    - Define asset-vulnerability association response models.
    - Validate and normalize API-facing input.
    - Enforce application-level input length restrictions.
    - Reject unexpected fields in request payloads.
    - Support serialization from SQLAlchemy ORM records.

Security considerations:
    - Request schemas enforce supported classification values.
    - String length restrictions limit oversized field values.
    - Unexpected request fields are explicitly rejected.
    - Response schemas expose only explicitly declared fields.
    - Schema validation does not replace authentication,
      authorization, or database integrity constraints.
"""

from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    field_validator,
)

# =============================================================================
# INPUT VALIDATION CONSTANTS
# =============================================================================

MAX_HOSTNAME_LENGTH: int = 253
MAX_CVE_ID_LENGTH: int = 32
MAX_VULNERABILITY_DESCRIPTION_LENGTH: int = 4096

CVE_ID_PATTERN: str = r"^CVE-[0-9]{4}-[0-9]{4,}$"


# =============================================================================
# ASSET CREATION SCHEMAS
# =============================================================================


# Validate the information required to create an asset.
class AssetCreate(BaseModel):
    """
    Validate asset information submitted through the ATLAS API.

    Require a nonempty hostname, a valid IPv4 or IPv6 address,
    and a supported asset criticality classification.

    Normalize surrounding hostname whitespace, enforce hostname
    length restrictions, and reject unexpected request fields.
    """

    hostname: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True,
            min_length=1,
            max_length=MAX_HOSTNAME_LENGTH,
        ),
    ]
    ip_address: IPvAnyAddress
    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    model_config = ConfigDict(extra="forbid")

    # Require textual IP addresses before Pydantic performs type conversion.
    @field_validator("ip_address", mode="before")
    @classmethod
    def validate_ip_address_input(cls, value: object) -> str:
        """
        Validate the raw input type of an asset IP address.

        Require clients to provide IP addresses as strings before
        Pydantic performs IPv4 or IPv6 address validation.

        Prevent implicit conversion of integers, booleans, and other
        unsupported input types into IP address objects.

        Args:
            value: Raw IP address input supplied by the client.

        Returns:
            str: Original textual IP address input.

        Raises:
            ValueError: If the supplied input is not a string.
        """
        if not isinstance(value, str):
            raise ValueError("IP address must be provided as a string.")

        return value


# =============================================================================
# ASSET RESPONSE SCHEMAS
# =============================================================================


# Define the public API representation of a stored asset.
class AssetResponse(BaseModel):
    """
    Represent an asset returned by the ATLAS Security API.

    Expose the asset hostname, IP address, and criticality
    classification to API clients.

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

    Reject unexpected request fields before modifying database records.
    """

    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    model_config = ConfigDict(extra="forbid")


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

    Require a structurally valid CVE identifier and a nonempty
    vulnerability description.

    Normalize surrounding description whitespace, enforce string
    length restrictions, and reject unexpected request fields.

    Restrict severity to the supported ATLAS classifications:
    LOW, MEDIUM, HIGH, and CRITICAL.

    CVE identifier validation verifies structural formatting but
    does not verify existence in an external vulnerability database.
    """

    cve_id: str = Field(
        pattern=CVE_ID_PATTERN,
        max_length=MAX_CVE_ID_LENGTH,
    )
    description: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True,
            min_length=1,
            max_length=MAX_VULNERABILITY_DESCRIPTION_LENGTH,
        ),
    ]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    model_config = ConfigDict(extra="forbid")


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

    Reject unexpected request fields before the vulnerability
    repository modifies database records.
    """

    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    model_config = ConfigDict(extra="forbid")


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
