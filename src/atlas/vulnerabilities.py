"""
Vulnerability management components for the ATLAS platform.

This module defines domain models and in-memory relationship
management structures used to represent security vulnerabilities
and their associations with organizational assets.

Responsibilities:
    - Represent security vulnerability records.
    - Validate vulnerability identifiers and descriptions.
    - Define supported vulnerability severity classifications.
    - Represent asset-vulnerability relationships.
    - Provide in-memory association management and lookup operations.
    - Support cybersecurity risk assessment.

Persistent vulnerability records and asset-vulnerability
relationships are managed separately through the ATLAS
database and repository layers.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, StringConstraints


class Vulnerability(BaseModel):
    """
    Represent a security vulnerability tracked by ATLAS.

    Store identifying information and severity details
    for vulnerabilities that may affect organizational assets.
    """

    cve_id: Annotated[
        str,
        StringConstraints(
            pattern=r"^CVE-\d{4}-\d{4,}$",
        ),
    ]
    description: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True,
            min_length=1,
        ),
    ]
    severity: Literal["low", "medium", "high", "critical"]


class AssetVulnerability(BaseModel):
    """
    Represent an association between an asset and a vulnerability.

    Store the hostname of an affected organizational asset
    and the CVE identifier of a vulnerability associated with it.
    """

    hostname: str
    cve_id: str


class VulnerabilityRegistry:
    """
    Manage in-memory asset-vulnerability associations within ATLAS.

    Maintain unique relationships between organizational assets
    and identified security vulnerabilities, supporting association
    registration, relationship lookup, and risk analysis.

    Associations are stored in memory and are not automatically
    persisted to the application database.
    """

    def __init__(self) -> None:
        """
        Initialize an empty ATLAS vulnerability association registry.

        Create an instance-specific set to store unique combinations
        of asset hostnames and CVE identifiers.
        """
        self.associations: set[tuple[str, str]] = set()

    def register_association(self, association: AssetVulnerability) -> None:
        """
        Register an asset-vulnerability relationship in ATLAS.

        Store a unique tuple containing the asset hostname
        and CVE identifier from the supplied association.
        """
        cve_id = association.cve_id
        hostname = association.hostname
        self.associations.add((hostname, cve_id))

    def get_vulnerabilities_for_asset(self, hostname: str) -> set[str]:
        """
        Retrieve vulnerability identifiers associated with an asset.

        Return a set of unique CVE identifiers registered against
        the supplied hostname. Return an empty set when no
        matching associations exist.
        """
        return {
            cve_id
            for asset_hostname, cve_id in self.associations
            if asset_hostname == hostname
        }

    def get_assets_for_vulnerability(self, cve_id: str) -> set[str]:
        """
        Retrieve asset hostnames associated with a vulnerability.

        Return a set of unique hostnames registered against
        the supplied CVE identifier. Return an empty set when
        no matching associations exist.
        """
        return {
            hostname
            for hostname, asset_cve_id in self.associations
            if asset_cve_id == cve_id
        }
