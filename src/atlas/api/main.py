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
from fastapi.middleware.cors import CORSMiddleware

from atlas.api.routes.assets import router as asset_router
from atlas.api.routes.risk import router as risk_router
from atlas.api.routes.vulnerabilities import router as vulnerability_router

# Initialize the ATLAS web API application.
app = FastAPI(
    title="ATLAS Security API",
    description="Cybersecurity asset and vulnerability management API.",
    version="0.1.0",
)

# Allow the local React development server to access the ATLAS API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type"],
)

# =============================================================================
# API ROUTER REGISTRATION
# =============================================================================

# Register asset management endpoints with the main application.
app.include_router(asset_router)
app.include_router(vulnerability_router)
app.include_router(risk_router)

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
