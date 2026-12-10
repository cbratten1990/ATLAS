"""
Automated tests for ATLAS asset inventory models.

Verify that asset data is accepted, validated, and rejected
appropriately to maintain reliable cybersecurity inventory records.
"""

import json
from ipaddress import IPv4Address

import pytest
from pydantic import ValidationError

from atlas.assets import Asset, AssetInventory

# ======================================
# FIXTURES
# ======================================


# Provide a valid sample asset for ATLAS model tests.
@pytest.fixture
def sample_asset() -> Asset:
    """
    Provide a valid sample asset for ATLAS model tests.

    Return a consistently configured Asset instance that tests
    can reuse to verify inventory model behavior.
    """
    return Asset(
        hostname="WEB-SERVER-01",
        ip_address="192.168.1.10",  # type: ignore[arg-type]
        criticality="high",
    )


# Provide a fresh, empty ATLAS asset inventory for testing.
@pytest.fixture
def empty_inventory() -> AssetInventory:
    """
    Provide a fresh, empty ATLAS asset inventory for testing.

    Return a new AssetInventory instance so tests can
    operate on independent inventory dictionaries.
    """
    return AssetInventory()


# Provide an ATLAS inventory containing four organizational assets.
@pytest.fixture
def populated_inventory(
    empty_inventory: AssetInventory,
    sample_asset: Asset,
) -> AssetInventory:
    """
    Provide an ATLAS inventory containing four organizational assets.

    Populate a fresh inventory with assets representing
    low, medium, high, and critical business criticality
    levels for use in inventory management tests.
    """
    db_server: Asset = Asset(
        hostname="DB-SERVER-01",
        ip_address="192.168.1.20",  # type: ignore[arg-type]
        criticality="critical",
    )
    workstation: Asset = Asset(
        hostname="WORKSTATION-01",
        ip_address="192.168.1.30",  # type: ignore[arg-type]
        criticality="low",
    )
    file_server: Asset = Asset(
        hostname="FILE-SERVER-01",
        ip_address="192.168.1.40",  # type: ignore[arg-type]
        criticality="medium",
    )
    empty_inventory.add_asset(sample_asset)
    empty_inventory.add_asset(db_server)
    empty_inventory.add_asset(workstation)
    empty_inventory.add_asset(file_server)

    return empty_inventory


# ===========================================
# ASSET MODEL TESTS
# ===========================================


# Verify that the sample asset fixture provides a valid Asset instance.
def test_valid_asset_creation(sample_asset: Asset) -> None:
    """
    Verify that the sample asset fixture provides a valid Asset instance.

    Confirm that the fixture preserves the expected hostname and
    criticality while storing the IP address as an IPv4Address.
    """
    assert sample_asset.hostname == "WEB-SERVER-01"
    assert sample_asset.criticality == "high"
    assert isinstance(sample_asset.ip_address, IPv4Address)
    assert str(sample_asset.ip_address) == "192.168.1.10"


# Verify that ATLAS rejects assets with invalid IPv4 addresses.
def test_invalid_ip_address() -> None:
    """
    Verify that ATLAS rejects assets with invalid IPv4 addresses.

    Confirm that an invalid IP address raises a Pydantic
    ValidationError associated with the ip_address field
    and classified as an ip_any_address error.
    """
    with pytest.raises(ValidationError) as exc_info:
        Asset(
            hostname="INVALID-SERVER",
            ip_address="999.999.999.999",  # type: ignore[arg-type]
            criticality="high",
        )

    errors = exc_info.value.errors()

    assert errors[0]["loc"] == ("ip_address",)
    assert errors[0]["type"] == "ip_any_address"


# Verify that ATLAS rejects assets missing a required hostname.
def test_missing_hostname() -> None:
    """
    Verify that ATLAS rejects assets missing a required hostname.

    Confirm that omitting the hostname raises a Pydantic
    ValidationError associated with the hostname field
    and classified as a missing field error.
    """
    with pytest.raises(ValidationError) as exc_info:
        Asset(  # type: ignore[call-arg]
            ip_address="192.168.1.10",  # type: ignore[arg-type]
            criticality="high",
        )

    errors = exc_info.value.errors()

    assert errors[0]["loc"] == ("hostname",)
    assert errors[0]["type"] == "missing"


# Verify that ATLAS rejects empty and whitespace-only hostnames.
@pytest.mark.parametrize(
    "hostname",
    ["", "   "],
)
def test_invalid_hostname(hostname: str) -> None:
    """
    Verify that ATLAS rejects empty and whitespace-only hostnames.

    Confirm that invalid hostname values raise a Pydantic
    ValidationError associated with the hostname field
    and classified as a string_too_short error.
    """
    with pytest.raises(ValidationError) as exc_info:
        Asset(
            hostname=hostname,
            ip_address="192.168.1.10",  # type: ignore[arg-type]
            criticality="high",
        )

    errors = exc_info.value.errors()

    assert errors[0]["loc"] == ("hostname",)
    assert errors[0]["type"] == "string_too_short"


# Verify that ATLAS removes surrounding hostname whitespace.
def test_hostname_whitespace_normalization() -> None:
    """
    Verify that ATLAS removes surrounding hostname whitespace.

    Confirm that leading and trailing spaces are stripped while
    preserving the valid hostname during asset creation.
    """
    server_1: Asset = Asset(
        hostname="   DATABASE-01   ",
        ip_address="192.168.1.30",  # type: ignore[arg-type]
        criticality="critical",
    )

    assert server_1.hostname == "DATABASE-01"


# Verify that a fixture-provided asset can be modified independently.
def test_fixture_asset_modification(sample_asset: Asset) -> None:
    """
    Verify that a fixture-provided asset can be modified independently.

    Change the sample asset's criticality and confirm that the
    updated value is stored within the current test.
    """
    sample_asset.criticality = "critical"

    assert sample_asset.criticality == "critical"


# Verify that each test receives an independent sample asset.
def test_fixture_asset_isolation(sample_asset: Asset) -> None:
    """
    Verify that each test receives an independent sample asset.

    Confirm that modifications made to an asset in another test
    do not affect the fixture's original criticality value.
    """
    assert sample_asset.criticality == "high"


# Verify that separately constructed assets are independent objects.
def test_fixture_creates_independent_objects(sample_asset: Asset) -> None:
    """
    Verify that separately constructed assets are independent objects.

    Confirm that the fixture-provided asset and a newly created Asset
    have matching hostname values but distinct object identities.
    """
    server_1: Asset = Asset(
        hostname="WEB-SERVER-01",
        ip_address="192.168.1.10",  # type: ignore[arg-type]
        criticality="high",
    )

    assert server_1 is not sample_asset
    assert server_1.hostname == sample_asset.hostname
    assert server_1 == sample_asset


# Verify that ATLAS rejects unsupported asset criticality values.
@pytest.mark.parametrize(
    "criticality",
    ["banana", "HIGH", ""],
)
def test_invalid_criticality(criticality: str) -> None:
    """
    Verify that ATLAS rejects unsupported asset criticality values.

    Confirm that invalid, incorrectly capitalized, and empty
    criticality values raise a Pydantic ValidationError associated
    with the criticality field and classified as a literal_error.
    """
    with pytest.raises(ValidationError) as exc_info:
        Asset(
            hostname="DATABASE-01",
            ip_address="192.168.1.30",  # type: ignore[arg-type]
            criticality=criticality,  # type: ignore[arg-type]
        )

    errors = exc_info.value.errors()

    assert errors[0]["loc"] == ("criticality",)
    assert errors[0]["type"] == "literal_error"


# Verify that ATLAS accepts all supported asset criticality levels.
@pytest.mark.parametrize(
    "criticality",
    ["low", "medium", "high", "critical"],
)
def test_valid_criticality_levels(
    criticality: str,
) -> None:
    """
    Verify that ATLAS accepts all supported asset criticality levels.

    Confirm that each permitted criticality value is preserved
    when constructing a valid organizational asset.
    """
    server_1: Asset = Asset(
        hostname="DATABASE-01",
        ip_address="192.168.1.30",  # type: ignore[arg-type]
        criticality=criticality,  # type: ignore[arg-type]
    )

    assert server_1.criticality == criticality


# Verify that ATLAS identifies multiple invalid asset fields.
def test_multiple_invalid_asset_fields() -> None:
    """
    Verify that ATLAS identifies multiple invalid asset fields.

    Confirm that invalid hostname, IPv4 or IPv6 address, and criticality
    values produce three validation errors with the expected
    field locations and corresponding error types.
    """
    with pytest.raises(ValidationError) as exc_info:
        Asset(
            hostname="",
            ip_address="999.999.999.999",  # type: ignore[arg-type]
            criticality="banana",  # type: ignore[arg-type]
        )

    errors = exc_info.value.errors()
    locations = {error["loc"] for error in errors}
    error_types = {error["loc"][0]: error["type"] for error in errors}

    assert len(errors) == 3
    assert locations == {
        ("hostname",),
        ("ip_address",),
        ("criticality",),
    }
    assert error_types == {
        "hostname": "string_too_short",
        "ip_address": "ip_any_address",
        "criticality": "literal_error",
    }


# Verify that ATLAS assets can be serialized into dictionaries.
def test_asset_model_dump(sample_asset: Asset) -> None:
    """
    Verify that ATLAS assets can be serialized into dictionaries.

    Confirm that Pydantic model_dump preserves the expected
    hostname, IPv4Address object, and criticality values.
    """
    asset_data = sample_asset.model_dump()

    assert asset_data["hostname"] == "WEB-SERVER-01"
    assert isinstance(asset_data["ip_address"], IPv4Address)
    assert asset_data["criticality"] == "high"


# Verify that ATLAS assets support JSON-compatible serialization.
def test_asset_model_dump_json_mode(sample_asset: Asset) -> None:
    """
    Verify that ATLAS assets support JSON-compatible serialization.

    Confirm that model_dump in JSON mode converts the IPv4Address
    into a string while preserving the hostname and criticality.
    """
    asset_data = sample_asset.model_dump(mode="json")

    assert asset_data["hostname"] == "WEB-SERVER-01"
    assert asset_data["ip_address"] == "192.168.1.10"
    assert isinstance(asset_data["ip_address"], str)
    assert asset_data["criticality"] == "high"


# Verify that ATLAS assets serialize into valid JSON strings.
def test_asset_model_dump_json(sample_asset: Asset) -> None:
    """
    Verify that ATLAS assets serialize into valid JSON strings.

    Confirm that model_dump_json produces a string containing
    the expected asset information and that json.loads can
    deserialize it into a dictionary with matching field values.
    """
    json_output: str = sample_asset.model_dump_json()

    assert isinstance(json_output, str)
    assert "WEB-SERVER-01" in json_output
    assert "192.168.1.10" in json_output
    assert "high" in json_output

    parsed_data = json.loads(json_output)

    assert parsed_data["hostname"] == "WEB-SERVER-01"
    assert parsed_data["ip_address"] == "192.168.1.10"
    assert parsed_data["criticality"] == "high"


# Verify that ATLAS assets survive a JSON serialization round trip.
def test_asset_json_round_trip(sample_asset: Asset) -> None:
    """
    Verify that ATLAS assets survive a JSON serialization round trip.

    Confirm that serializing an Asset to JSON and validating
    that JSON reconstructs an equivalent Asset with the
    expected field types and values.
    """
    json_output: str = sample_asset.model_dump_json()
    restored_asset: Asset = Asset.model_validate_json(json_output)

    assert isinstance(restored_asset, Asset)
    assert isinstance(restored_asset.ip_address, IPv4Address)
    assert restored_asset == sample_asset
    assert restored_asset is not sample_asset


# Verify that ATLAS rejects invalid asset data supplied as JSON.
def test_invalid_asset_json() -> None:
    """
    Verify that ATLAS rejects invalid asset data supplied as JSON.

    Confirm that model_validate_json raises a Pydantic
    ValidationError when a JSON asset contains an unsupported
    criticality value.
    """
    json_data: str = (
        '{"hostname":"DATABASE-01","ip_address":"192.168.1.30","criticality":"banana"}'
    )
    with pytest.raises(ValidationError) as exc_info:
        Asset.model_validate_json(json_data)

    errors = exc_info.value.errors()

    assert errors[0]["loc"] == ("criticality",)
    assert errors[0]["type"] == "literal_error"


# Verify that ATLAS rejects malformed JSON asset input.
def test_malformed_asset_json() -> None:
    """
    Verify that ATLAS rejects malformed JSON asset input.

    Confirm that model_validate_json raises a Pydantic
    ValidationError classified as json_invalid when the
    supplied JSON string contains invalid syntax.
    """
    json_data: str = '{"hostname": "DATABASE-01",'
    with pytest.raises(ValidationError) as exc_info:
        Asset.model_validate_json(json_data)

    errors = exc_info.value.errors()

    assert errors[0]["type"] == "json_invalid"


# Verify that JSON validation rejects unsupported input types.
def test_asset_json_rejects_dictionary() -> None:
    """
    Verify that JSON validation rejects unsupported input types.

    Confirm that model_validate_json raises a ValidationError
    when supplied with a Python dictionary instead of a
    JSON string or bytes-like input.
    """
    asset_data = {
        "hostname": "DATABASE-01",
        "ip_address": "192.168.1.30",
        "criticality": "high",
    }
    with pytest.raises(ValidationError) as exc_info:
        Asset.model_validate_json(asset_data)  # type: ignore[arg-type]

    errors = exc_info.value.errors()

    assert errors[0]["type"] == "json_type"


# Verify that ATLAS constructs valid assets from Python dictionaries.
def test_asset_model_validate_dictionary() -> None:
    """
    Verify that ATLAS constructs valid assets from Python dictionaries.

    Confirm that model_validate accepts a dictionary containing
    valid asset information and converts its fields into the
    appropriate types.
    """
    asset_data = {
        "hostname": "FIREWALL-01",
        "ip_address": "10.0.0.1",
        "criticality": "critical",
    }
    validated_asset: Asset = Asset.model_validate(asset_data)

    assert isinstance(validated_asset, Asset)
    assert validated_asset.hostname == "FIREWALL-01"
    assert isinstance(validated_asset.ip_address, IPv4Address)
    assert str(validated_asset.ip_address) == "10.0.0.1"
    assert validated_asset.criticality == "critical"


# Verify that ATLAS rejects invalid asset dictionaries.
def test_asset_model_validate_invalid_dictionary() -> None:
    """
    Verify that ATLAS rejects invalid asset dictionaries.

    Confirm that model_validate raises a ValidationError
    when a dictionary contains an invalid IP address
    and identifies the offending field and error type.
    """
    asset_data = {
        "hostname": "ROUTER_1",
        "ip_address": "999.999.999.999",
        "criticality": "high",
    }
    with pytest.raises(ValidationError) as exc_info:
        Asset.model_validate(asset_data)

    errors = exc_info.value.errors()

    assert errors[0]["loc"] == ("ip_address",)
    assert errors[0]["type"] == "ip_any_address"


# ===========================================
# ASSET INVENTORY TESTS
# ===========================================


# Verify that ATLAS initializes an empty asset inventory.
def test_asset_inventory_initialization(empty_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS initializes an empty asset inventory.

    Confirm that a newly created AssetInventory contains
    an empty dictionary ready to store organizational assets.
    """
    assert isinstance(empty_inventory.assets, dict)
    assert empty_inventory.assets == {}
    assert len(empty_inventory.assets) == 0


# Verify that separate ATLAS inventories maintain independent storage.
def test_asset_inventory_independent_instances() -> None:
    """
    Verify that separate ATLAS inventories maintain independent storage.

    Confirm that two AssetInventory instances have distinct
    asset dictionaries rather than sharing the same object.
    """
    inventory_1: AssetInventory = AssetInventory()
    inventory_2: AssetInventory = AssetInventory()

    assert inventory_1.assets == {}
    assert inventory_2.assets == {}
    assert inventory_1.assets == inventory_2.assets
    assert inventory_1.assets is not inventory_2.assets


# Verify that ATLAS stores assets in its inventory.
def test_add_asset_to_inventory(sample_asset: Asset) -> None:
    """
    Verify that ATLAS stores assets in its inventory.

    Confirm that add_asset stores an Asset instance using
    its hostname as the dictionary key and preserves
    the original Asset object.
    """
    inventory: AssetInventory = AssetInventory()
    inventory.add_asset(sample_asset)

    assert len(inventory.assets) == 1
    assert "WEB-SERVER-01" in inventory.assets
    assert inventory.assets["WEB-SERVER-01"] is sample_asset


# Verify that ATLAS can store multiple organizational assets.
def test_add_multiple_assets_to_inventory(sample_asset: Asset) -> None:
    """
    Verify that ATLAS can store multiple organizational assets.

    Confirm that adding two assets with different hostnames
    creates separate inventory entries and preserves
    both original Asset instances.
    """
    inventory: AssetInventory = AssetInventory()
    second_asset: Asset = Asset(
        hostname="DATABASE-01",
        ip_address="192.168.1.20",  # type: ignore[arg-type]
        criticality="critical",
    )
    inventory.add_asset(sample_asset)
    inventory.add_asset(second_asset)

    assert len(inventory.assets) == 2
    assert "WEB-SERVER-01" in inventory.assets
    assert "DATABASE-01" in inventory.assets
    assert inventory.assets["WEB-SERVER-01"] is sample_asset
    assert inventory.assets["DATABASE-01"] is second_asset


# Verify that ATLAS rejects duplicate asset hostnames.
def test_add_duplicate_hostname_raises_value_error(sample_asset: Asset) -> None:
    """
    Verify that ATLAS rejects duplicate asset hostnames.

    Confirm that adding an Asset with an existing hostname
    raises ValueError and preserves the original inventory
    entry without modifying its contents.
    """
    inventory: AssetInventory = AssetInventory()
    replacement_asset: Asset = Asset(
        hostname="WEB-SERVER-01",
        ip_address="192.168.1.99",  # type: ignore[arg-type]
        criticality="critical",
    )
    inventory.add_asset(sample_asset)
    with pytest.raises(ValueError) as exc_info:
        inventory.add_asset(replacement_asset)

    assert len(inventory.assets) == 1
    assert "WEB-SERVER-01" in inventory.assets
    assert inventory.assets["WEB-SERVER-01"] is not replacement_asset
    assert inventory.assets["WEB-SERVER-01"] is sample_asset
    assert "WEB-SERVER-01" in str(exc_info.value)


# Verify that ATLAS retrieves an existing asset by hostname.
def test_get_existing_asset(
    sample_asset: Asset,
    empty_inventory: AssetInventory,
) -> None:
    """
    Verify that ATLAS retrieves an existing asset by hostname.

    Confirm that get_asset returns the original Asset
    instance associated with the requested hostname.
    """
    empty_inventory.add_asset(sample_asset)
    retrieved_asset: Asset = empty_inventory.get_asset("WEB-SERVER-01")

    assert isinstance(retrieved_asset, Asset)
    assert retrieved_asset is sample_asset
    assert len(empty_inventory.assets) == 1


# Verify that ATLAS rejects retrieval of unknown assets.
def test_get_nonexistent_asset(empty_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS rejects retrieval of unknown assets.

    Confirm that get_asset raises KeyError when the
    requested hostname does not exist in the inventory.
    """
    with pytest.raises(KeyError) as exc_info:
        empty_inventory.get_asset("MISSING-SERVER")

    assert exc_info.value.args[0] == "MISSING-SERVER"
    assert len(empty_inventory.assets) == 0


# Verify that the populated inventory contains four expected assets.
def test_populated_inventory_contains_expected_assets(
    populated_inventory: AssetInventory,
) -> None:
    """
    Verify that the populated inventory contains four expected assets.

    Confirm that each organizational asset is stored under
    its hostname with the correct business criticality.
    """
    assert len(populated_inventory.assets) == 4
    assert populated_inventory.get_asset("WEB-SERVER-01").criticality == "high"
    assert populated_inventory.get_asset("DB-SERVER-01").criticality == "critical"
    assert populated_inventory.get_asset("WORKSTATION-01").criticality == "low"
    assert populated_inventory.get_asset("FILE-SERVER-01").criticality == "medium"


# Verify that ATLAS removes an existing organizational asset.
def test_remove_existing_asset(populated_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS removes an existing organizational asset.

    Confirm that removing an asset deletes its hostname
    from the inventory while preserving the other assets.
    """
    assert len(populated_inventory.assets) == 4
    populated_inventory.remove_asset("DB-SERVER-01")

    assert len(populated_inventory.assets) == 3
    assert "DB-SERVER-01" not in populated_inventory.assets
    assert "WEB-SERVER-01" in populated_inventory.assets
    assert "WORKSTATION-01" in populated_inventory.assets
    assert "FILE-SERVER-01" in populated_inventory.assets


# Verify that ATLAS rejects removal of an unknown asset.
def test_remove_nonexistent_asset(populated_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS rejects removal of an unknown asset.

    Confirm that removing a nonexistent hostname raises
    KeyError and preserves all existing inventory entries.
    """
    original_assets: dict[str, Asset] = populated_inventory.assets.copy()
    with pytest.raises(KeyError) as exc_info:
        populated_inventory.remove_asset("MISSING-SERVER")

    assert exc_info.value.args[0] == "MISSING-SERVER"
    assert len(populated_inventory.assets) == 4
    assert populated_inventory.assets == original_assets


# Verify that removing an asset affects only its own inventory.
def test_removing_asset_does_not_affect_another_inventory(
    populated_inventory: AssetInventory,
    sample_asset: Asset,
) -> None:
    """
    Verify that removing an asset affects only its own inventory.

    Confirm that two independent AssetInventory instances
    maintain separate dictionaries when an asset is removed.
    """
    second_inventory: AssetInventory = AssetInventory()
    second_inventory.add_asset(sample_asset)
    assert len(populated_inventory.assets) == 4
    assert len(second_inventory.assets) == 1
    populated_inventory.remove_asset("WEB-SERVER-01")

    assert len(populated_inventory.assets) == 3
    assert "WEB-SERVER-01" not in populated_inventory.assets
    assert len(second_inventory.assets) == 1
    assert second_inventory.get_asset("WEB-SERVER-01") is sample_asset


# Verify that ATLAS reports zero assets for an empty inventory.
def test_count_assets_empty_inventory(empty_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS reports zero assets for an empty inventory.

    Confirm that count_assets returns an integer value
    of zero when no organizational assets are stored.
    """
    asset_count: int = empty_inventory.count_assets()

    assert type(asset_count) is int
    assert asset_count == 0


# Verify that ATLAS counts assets in a populated inventory.
def test_count_assets_populated_inventory(populated_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS counts assets in a populated inventory.

    Confirm that count_assets returns the correct total
    number of organizational assets currently stored.
    """
    asset_count: int = populated_inventory.count_assets()

    assert type(asset_count) is int
    assert asset_count == 4


# Verify that ATLAS updates the asset count after removal.
def test_count_assets_after_removal(populated_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS updates the asset count after removal.

    Confirm that count_assets reflects the reduced number
    of organizational assets after an existing asset is deleted.
    """
    asset_count: int = populated_inventory.count_assets()
    assert asset_count == 4
    populated_inventory.remove_asset("DB-SERVER-01")
    new_asset_count: int = populated_inventory.count_assets()

    assert new_asset_count == 3
    assert "DB-SERVER-01" not in populated_inventory.assets


# Verify that ATLAS recognizes an existing asset hostname.
def test_has_asset_existing_hostname(populated_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS recognizes an existing asset hostname.

    Confirm that has_asset returns True when the
    requested hostname is registered in the inventory.
    """
    asset_exists: bool = populated_inventory.has_asset("WEB-SERVER-01")

    assert asset_exists is True
    assert type(asset_exists) is bool


# Verify that ATLAS rejects an unregistered asset hostname.
def test_has_asset_missing_hostname(populated_inventory: AssetInventory) -> None:
    """
    Verify that ATLAS rejects an unregistered asset hostname.

    Confirm that has_asset returns False when the
    requested hostname does not exist in the inventory.
    """
    asset_exists: bool = populated_inventory.has_asset("UNKNOWN-SERVER")

    assert asset_exists is False
