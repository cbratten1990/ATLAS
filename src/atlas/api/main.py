"""
ATLAS Security API application entry point.

Initialize and configure the FastAPI application responsible for
exposing ATLAS cybersecurity management functionality through HTTP.

Responsibilities:
    - Initialize application metadata and API documentation.
    - Configure cross-origin resource sharing restrictions.
    - Register asset and vulnerability management endpoints.
    - Register asset-vulnerability association endpoints.
    - Register cybersecurity risk assessment and reporting endpoints.
    - Provide application health monitoring.
    - Expose the application entry point for the ASGI web server.
    - Initialize required database tables during application startup.
    - Release database engine resources during application shutdown.

Security considerations:
    - Cross-origin browser access is restricted to approved local
      frontend development origins.
    - Cross-origin credential sharing is disabled.
    - ATLAS is intended for local development and demonstration.
    - Authentication and authorization are not implemented.
    - The API must not be exposed to untrusted networks without
      additional security controls.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from atlas import __version__
from atlas.api.routes.assets import router as asset_router
from atlas.api.routes.risk import router as risk_router
from atlas.api.routes.vulnerabilities import router as vulnerability_router
from atlas.database import engine, initialize_database

# =============================================================================
# APPLICATION LIFECYCLE
# =============================================================================


# Manage database initialization and resource cleanup.
@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
    """
    Manage startup and shutdown operations for the ATLAS API.

    Initialize required database tables before the application
    begins accepting HTTP requests.

    Release pooled database connections when the application
    shuts down or database initialization fails.

    Args:
        application: FastAPI application associated with the
            current lifecycle.

    Yields:
        None: Control to the running FastAPI application.

    Raises:
        SQLAlchemyError: If database initialization fails.
    """
    try:
        initialize_database(engine)
        yield
    finally:
        engine.dispose()


# =============================================================================
# APPLICATION CONFIGURATION
# =============================================================================

# Initialize the ATLAS web API application.
app: FastAPI = FastAPI(
    title="ATLAS Security API",
    description=(
        "Cybersecurity asset inventory, vulnerability management, "
        "and security risk assessment API."
    ),
    version=__version__,
    license_info={
        "name": "MIT",
        "identifier": "MIT",
    },
    lifespan=lifespan,
)

# =============================================================================
# CROSS-ORIGIN RESOURCE SHARING CONFIGURATION
# =============================================================================

# Define approved local frontend development origins.
ALLOWED_ORIGINS: list[str] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

# Define HTTP methods required by the ATLAS frontend.
ALLOWED_METHODS: list[str] = [
    "GET",
    "POST",
    "PATCH",
    "DELETE",
]

# Define additional permitted cross-origin request headers.
ALLOWED_HEADERS: list[str] = [
    "Content-Type",
]

# Restrict cross-origin browser access to approved frontend origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=ALLOWED_METHODS,
    allow_headers=ALLOWED_HEADERS,
)

# =============================================================================
# API ROUTER REGISTRATION
# =============================================================================

# Register asset management and association endpoints.
app.include_router(asset_router)

# Register vulnerability management endpoints.
app.include_router(vulnerability_router)

# Register cybersecurity risk assessment and reporting endpoints.
app.include_router(risk_router)

# =============================================================================
# HEALTH CHECK ENDPOINTS
# =============================================================================


# Provide a simple endpoint for checking API availability.
@app.get("/health")
def health_check() -> dict[str, str]:
    """
    Return the operational status of the ATLAS API.

    Provide a lightweight availability check without exposing
    internal application configuration, database contents, or
    sensitive system information.

    Returns:
        dict[str, str]: Application health status.
    """
    return {"status": "healthy"}
