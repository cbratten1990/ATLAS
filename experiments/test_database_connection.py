# =============================================================================
# ATLAS DATABASE CONNECTION EXPERIMENT
# =============================================================================

from sqlalchemy import text

from atlas.database import Base, engine

# Create database tables defined by our SQLAlchemy models.
Base.metadata.create_all(engine)

# Open a database connection and close it automatically afterward.
with engine.connect() as connection:

    # Wrap the SQL statement so SQLAlchemy can execute it.
    statement = text("SELECT 1 + 1")

    # Send the SQL statement to SQLite.
    result = connection.execute(statement)

    # Retrieve the first column of the first result row.
    value = result.scalar_one()

    print(f"Database returned: {value}")