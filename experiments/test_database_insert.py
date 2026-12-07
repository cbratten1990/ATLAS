"""
Experiment with inserting an asset into the ATLAS SQLite database.

Demonstrates creating an ORM object, adding it to a SQLAlchemy
session, and committing a transaction.
"""

from sqlalchemy.orm import Session

from atlas.database import AssetRecord, engine

# Create an asset record to be stored in the database.
asset = AssetRecord(
    hostname="WEB-SERVER-01",
    ip_address="192.168.1.10",
    criticality="critical",
)

# Open a database session.
with Session(engine) as session:
    # Stage the new asset for insertion.
    session.add(asset)

    # Commit the transaction to persist the asset.
    session.commit()

print("Asset successfully saved to the database!")
