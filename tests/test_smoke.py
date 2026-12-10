"""
Smoke tests for the ATLAS cybersecurity application.

Verify that the ATLAS package is installed and importable within
the configured Python environment.
"""

# =============================================================================
# PACKAGE IMPORT TESTS
# =============================================================================


# Verify that the ATLAS package can be imported successfully.
def test_atlas_import() -> None:
    """
    Verify that the ATLAS package can be imported successfully.

    This smoke test confirms that Python can locate the installed
    ATLAS package and that its module name matches the expected value.
    """
    import atlas

    assert atlas.__name__ == "atlas"
