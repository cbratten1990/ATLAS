"""
Reusable path parameter definitions for the ATLAS Security API.

This module centralizes validation requirements for identifiers
supplied through HTTP URL paths.

Responsibilities:
    - Enforce asset hostname length restrictions.
    - Enforce CVE identifier length and format restrictions.
    - Maintain consistent identifier validation across API routers.
    - Reuse validation constants defined by the request schemas.
"""

from typing import Annotated

from fastapi import Path

from atlas.api.schemas import (
    CVE_ID_PATTERN,
    MAX_CVE_ID_LENGTH,
    MAX_HOSTNAME_LENGTH,
)

# =============================================================================
# ASSET PATH PARAMETERS
# =============================================================================

# Validate asset identifiers supplied through HTTP URL paths.
HostnamePath = Annotated[
    str,
    Path(
        min_length=1,
        max_length=MAX_HOSTNAME_LENGTH,
        description="Hostname identifying a registered asset.",
    ),
]


# =============================================================================
# VULNERABILITY PATH PARAMETERS
# =============================================================================

# Validate CVE identifiers supplied through HTTP URL paths.
CveIdPath = Annotated[
    str,
    Path(
        pattern=CVE_ID_PATTERN,
        max_length=MAX_CVE_ID_LENGTH,
        description="CVE identifier identifying a registered vulnerability.",
    ),
]
