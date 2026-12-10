"""
Development asset seeding utility for ATLAS.

This script populates the local ATLAS database with sample
asset records for API development and manual testing.

Responsibilities:
    - Initialize database tables when necessary.
    - Create representative development asset records.
    - Avoid inserting duplicate asset hostnames.

This utility is intended for local development only.
"""

from sqlalchemy.orm import Session

from atlas.database import AssetRecord, engine, initialize_database
from atlas.repositories import AssetRepository

# =============================================================================
# DEVELOPMENT ASSET SEEDING
# =============================================================================


# Insert a sample asset when its hostname does not already exist.
def seed_assets() -> None:
    """
    Initialize database tables and insert a development asset.

    Preserve existing records when the sample hostname is already present.
    """
    initialize_database(engine)

    with Session(engine) as session:
        repository = AssetRepository(session)

        hostname = "WEB-SERVER-01"

        if repository.get_asset(hostname) is not None:
            print(f"Asset '{hostname}' already exists.")
            return

        asset = AssetRecord(
            hostname=hostname,
            ip_address="192.168.1.10",
            criticality="HIGH",
        )

        repository.add_asset(asset)

        print(f"Asset '{hostname}' created successfully.")


# =============================================================================
# SCRIPT ENTRY POINT
# =============================================================================

# Execute the development seed operation when run as a script.
if __name__ == "__main__":
    seed_assets()
