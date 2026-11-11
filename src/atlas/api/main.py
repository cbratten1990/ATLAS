"""
ATLAS Security API application entry point.

This module initializes and configures the FastAPI application used
to expose ATLAS cybersecurity management functionality through HTTP.

Responsibilities:
    - Initialize the FastAPI application and its metadata.
    - Register API routes for application health monitoring.
    - Provide the entry point for the ASGI web server.
    - Integrate API routers as the application expands.

Future functionality:
    - Asset inventory management endpoints.
    - Vulnerability management endpoints.
    - Asset-vulnerability association endpoints.
    - Security risk assessment and reporting endpoints.
"""

from fastapi import FastAPI

from atlas.api.routes.assets import router as asset_router
from atlas.api.routes.vulnerabilities import router as vulnerability_router

# Initialize the ATLAS web API application.
app = FastAPI(
    title="ATLAS Security API",
    description="Cybersecurity asset and vulnerability management API.",
    version="0.1.0",
)

# =============================================================================
# API ROUTER REGISTRATION
# =============================================================================

# Register asset management endpoints with the main application.
app.include_router(asset_router)
app.include_router(vulnerability_router)

# =============================================================================
# HEALTH CHECK ENDPOINTS
# =============================================================================

# Provide a simple endpoint for checking API availability.
@app.get("/health")
def health_check() -> dict[str, str]:
    """
    Return the operational status of the ATLAS API.
    """
    return {"status": "healthy"}