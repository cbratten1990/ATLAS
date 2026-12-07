def test_atlas_import():
    """
    Verify that the ATLAS package can be imported successfully.

    This smoke test confirms that Python can locate the installed
    ATLAS package and that its module name matches the expected value.
    """
    import atlas

    assert atlas.__name__ == "atlas"
