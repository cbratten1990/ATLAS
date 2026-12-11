"""
Asset inventory components for the ATLAS cybersecurity platform.

This module defines domain models and in-memory inventory
management structures used to represent, validate, and manage
organizational assets.

Responsibilities:
    - Represent organizational asset identifying information.
    - Validate asset hostnames and IP addresses.
    - Define supported asset criticality classifications.
    - Provide in-memory asset inventory management operations.
    - Support vulnerability assessment and risk prioritization.

Persistent asset storage is managed separately through the
ATLAS database and repository layers.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, IPvAnyAddress, StringConstraints


class Asset(BaseModel):
    """
    Represent an organizational asset tracked by ATLAS.

    Store and validate the asset's hostname, IPv4 or IPv6
    address, and business criticality classification.

    Asset information supports vulnerability assessment
    and cybersecurity risk prioritization.
    """

    hostname: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1),
    ]
    ip_address: IPvAnyAddress
    criticality: Literal["low", "medium", "high", "critical"]


class AssetInventory:
    """
    Manage an in-memory collection of organizational assets.

    Maintain Asset instances indexed by their hostnames and
    provide operations for managing and retrieving inventory
    records.

    Inventory records are stored in memory and are not
    automatically persisted to the application database.
    """

    def __init__(self) -> None:
        """
        Initialize a new, empty ATLAS asset inventory.

        Create an instance-specific dictionary to store Asset
        objects indexed by their hostnames.
        """
        self.assets: dict[str, Asset] = {}

    def add_asset(self, asset: Asset) -> None:
        """
        Add a unique organizational asset to the ATLAS inventory.

        Store the supplied Asset instance using its hostname as
        the dictionary key. Raise ValueError if the hostname
        already exists to prevent accidental overwriting.
        """
        if asset.hostname in self.assets:
            raise ValueError(f"Asset with hostname '{asset.hostname}' already exists")

        self.assets[asset.hostname] = asset

    def get_asset(self, hostname: str) -> Asset:
        """
        Retrieve an organizational asset by its hostname.

        Look up the specified hostname in the inventory
        dictionary and return its associated Asset instance.
        Raise KeyError if the hostname does not exist.
        """
        return self.assets[hostname]

    def remove_asset(self, hostname: str) -> None:
        """
        Remove an organizational asset from the ATLAS inventory.

        Delete the asset associated with the specified hostname.
        Raise KeyError if the hostname does not exist.
        """
        del self.assets[hostname]

    def count_assets(self) -> int:
        """
        Return the total number of assets in the ATLAS inventory.

        Count the organizational assets currently stored
        in the inventory dictionary and return the total.
        """
        return len(self.assets)

    def has_asset(self, hostname: str) -> bool:
        """
        Check whether an organizational asset exists in the inventory.

        Return True if the specified hostname is registered
        in the inventory dictionary, otherwise return False.
        """
        return hostname in self.assets
