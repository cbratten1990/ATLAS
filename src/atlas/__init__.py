"""
ATLAS cybersecurity risk management platform.

Provide package-level metadata for the ATLAS application,
including the installed distribution version.
"""

from importlib.metadata import version

# =============================================================================
# PACKAGE METADATA
# =============================================================================

# Retrieve the application version from installed package metadata.
__version__: str = version("atlas")