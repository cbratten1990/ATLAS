"""
Asset inventory components for the ATLAS cybersecurity platform.

This module will define the structures used to represent and
validate organizational assets, including their identifying
information and business criticality.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, IPvAnyAddress, StringConstraints


class Asset(BaseModel):
    """
    Represent an organizational asset tracked by ATLAS.

    Stores the asset's hostname, IP address, and business criticality
    for future vulnerability assessment and risk prioritization.
    """

    hostname: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1),
    ]
    ip_address: IPvAnyAddress
    criticality: Literal["low", "medium", "high", "critical"]


class AssetInventory:
    """
    Manage a collection of organizational assets in ATLAS.

    Maintain an internal inventory of Asset instances that
    can be expanded with asset management operations.
    """

    def __init__(self):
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
            raise ValueError(
                f"Asset with hostname '{asset.hostname}' already exists"
            )
        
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