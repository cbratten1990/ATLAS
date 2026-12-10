"""
ATLAS database configuration and SQLAlchemy ORM models.

This module configures the database engine and defines the ORM models
responsible for storing persistent ATLAS application data.

SQLite provides local database storage, while SQLAlchemy manages
database connectivity, object-relational mapping, database
table definitions, and relationships between records.

The database models represent organizational assets and security
vulnerabilities, providing the foundation for persistent asset
inventory, vulnerability management, and asset-vulnerability mapping.

Classes:
    Base: Declarative base class providing shared ORM metadata.
    AssetRecord: Persistent database representation of an ATLAS asset.
    VulnerabilityRecord: Persistent database representation of a
        security vulnerability.

Tables:
    asset_vulnerabilities: Association table linking assets to
        vulnerabilities through a composite primary key consisting
        of hostname and CVE identifier.

Functions:
    initialize_database: Create missing database tables using
        a supplied SQLAlchemy engine.

Constants:
    DATABASE_URL: SQLite connection string for the ATLAS database.

Attributes:
    engine: SQLAlchemy engine used to establish database connections.
"""

from sqlite3 import Connection, Cursor

from sqlalchemy import Column, ForeignKey, String, Table, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.pool import ConnectionPoolEntry


class Base(DeclarativeBase):
    """
    Base class for all ATLAS SQLAlchemy ORM models.

    Provides shared declarative mapping functionality and metadata
    used by SQLAlchemy to define and manage database tables.

    All ATLAS database model classes inherit from this class.
    """


# =============================================================================
# ASSET-VULNERABILITY ASSOCIATION TABLE
# =============================================================================


asset_vulnerabilities = Table(
    "asset_vulnerabilities",
    Base.metadata,
    Column(
        "hostname",
        String,
        ForeignKey("assets.hostname"),
        primary_key=True,
    ),
    Column(
        "cve_id",
        String,
        ForeignKey("vulnerabilities.cve_id"),
        primary_key=True,
    ),
)


class AssetRecord(Base):
    """
    Represent an ATLAS asset as a persistent database record.

    Maps asset information to the 'assets' database table using
    SQLAlchemy's Object-Relational Mapping (ORM) system.

    Supports a many-to-many relationship with vulnerability records
    through the asset_vulnerabilities association table.

    Attributes:
        hostname (str): Unique asset identifier and primary key.
        ip_address (str): IPv4 or IPv6 address assigned to the asset.
        criticality (str): Asset importance level (low, medium,
            high, or critical).
        vulnerabilities (list[VulnerabilityRecord]): Vulnerability
            records associated with this asset.
    """

    __tablename__ = "assets"

    hostname: Mapped[str] = mapped_column(
        String,
        primary_key=True,
    )
    ip_address: Mapped[str] = mapped_column(
        String,
        nullable=False,
    )
    criticality: Mapped[str] = mapped_column(
        String,
        nullable=False,
    )
    vulnerabilities: Mapped[list["VulnerabilityRecord"]] = relationship(
        secondary=asset_vulnerabilities,
        back_populates="assets",
    )


class VulnerabilityRecord(Base):
    """
    Represent a persistent security vulnerability in the ATLAS database.

    Store CVE identifiers, vulnerability descriptions, and severity
    classifications using SQLAlchemy ORM mappings.

    Attributes:
        cve_id (str): Unique CVE identifier for the vulnerability.
        description (str): Description of the security vulnerability.
        severity (str): Severity classification of the vulnerability.
        assets (list[AssetRecord]): Assets associated with this vulnerability.
    """

    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(
        String,
        primary_key=True,
    )
    description: Mapped[str] = mapped_column(
        String,
        nullable=False,
    )
    severity: Mapped[str] = mapped_column(
        String,
        nullable=False,
    )
    assets: Mapped[list["AssetRecord"]] = relationship(
        secondary=asset_vulnerabilities,
        back_populates="vulnerabilities",
    )


# =============================================================================
# ATLAS DATABASE CONFIGURATION
# =============================================================================

# SQLite database file used for persistent ATLAS storage.
DATABASE_URL: str = "sqlite:///atlas.db"


# Create the SQLAlchemy engine responsible for database connections.
engine: Engine = create_engine(
    DATABASE_URL,
    echo=False,
)


# Enable SQLite foreign-key enforcement for application database connections.
@event.listens_for(engine, "connect")
def enable_sqlite_foreign_keys(
    dbapi_connection: Connection,
    connection_record: ConnectionPoolEntry,
) -> None:
    """
    Enable foreign-key constraint enforcement for SQLite connections.

    Configure each new DBAPI connection to enforce relationships
    between assets, vulnerabilities, and their associations.

    Args:
        dbapi_connection: Newly established SQLite database connection.
        connection_record: SQLAlchemy connection pool entry associated
            with the database connection.

    Returns:
        None.
    """
    cursor: Cursor = dbapi_connection.cursor()

    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


# =============================================================================
# DATABASE INITIALIZATION
# =============================================================================


# Initialize missing database tables using the supplied SQLAlchemy engine.
def initialize_database(database_engine: Engine) -> None:
    """
    Initialize the database tables required by ATLAS.

    Create any missing tables defined by the application's SQLAlchemy
    ORM metadata without deleting or recreating existing tables.

    This operation can be performed repeatedly without removing
    existing asset records, vulnerability records, or associations.

    Args:
        database_engine: SQLAlchemy engine connected to the database
            requiring initialization.

    Raises:
        SQLAlchemyError: If database connectivity or table creation fails.

    Returns:
        None.
    """
    Base.metadata.create_all(bind=database_engine, checkfirst=True)
