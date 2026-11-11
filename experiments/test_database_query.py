"""
Retrieve an asset record from the ATLAS SQLite database.

Demonstrates SQLAlchemy ORM queries using select(), Session,
and scalar_one_or_none().
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from atlas.database import AssetRecord, engine

# Build a SQLAlchemy query for a specific asset.
statement = select(AssetRecord).where(
    AssetRecord.hostname == "WEB-SERVER-01"
)

# Open a session to execute the query.
with Session(engine) as session:

    # Execute the query and retrieve one ORM object or None.
    asset = session.scalars(statement).one_or_none()

    if asset is not None:
        print(f"Hostname: {asset.hostname}")
        print(f"IP Address: {asset.ip_address}")
        print(f"Criticality: {asset.criticality}")
    else:
        print("Asset not found.")