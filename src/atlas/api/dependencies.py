"""
Dependency providers for the ATLAS Security API.

This module defines reusable FastAPI dependencies responsible
for providing application resources to HTTP endpoints.

Responsibilities:
    - Create database sessions for incoming API requests.
    - Manage database session lifecycle and cleanup.
    - Provide reusable dependencies for API route handlers.

Security considerations:
    - Database sessions are scoped to individual API requests.
    - Authentication and authorization dependencies are outside
      the scope of the current single-user application.
"""

from collections.abc import Generator

from sqlalchemy.orm import Session

from atlas.database import engine

# =============================================================================
# DATABASE SESSION DEPENDENCIES
# =============================================================================


# Provide a managed SQLAlchemy session for an API request.
def get_db_session() -> Generator[Session, None, None]:
    """
    Yield a database session and close it after request processing.
    """
    with Session(engine) as session:
        yield session
