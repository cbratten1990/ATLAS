"""
Convert ATLAS database records into risk-engine domain models.

Provide conversion utilities that allow the FastAPI application
to reuse existing cybersecurity risk-assessment functionality.
"""

from atlas.assets import Asset
from atlas.database import AssetRecord

# =============================================================================
# ASSET DOMAIN CONVERSION
# =============================================================================


# Convert a persistent database asset into a validated risk-engine asset.
def asset_record_to_domain(record: AssetRecord) -> Asset:
    """
    Convert a SQLAlchemy AssetRecord into an ATLAS Asset model.

    Extract the asset hostname, IP address, and criticality
    from the database record.

    Normalize the database criticality classification to lowercase
    so it matches the risk engine's domain validation rules.

    Return a validated Asset instance suitable for risk assessment.
    """

    asset = Asset(
        hostname=record.hostname,
        ip_address=record.ip_address,
        criticality=record.criticality.lower(),
    )

    return asset