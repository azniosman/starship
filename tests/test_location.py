"""Tests for the plain country-name location segment."""

from starship_manager import country_display_name, format_location


def test_country_name_from_service_wins():
    data = {"country": "JP", "country_name": "Japan"}
    assert country_display_name(data) == "Japan"


def test_country_name_from_code_table():
    assert country_display_name({"country": "JP"}) == "Japan"
    assert country_display_name({"country": "sg"}) == "Singapore"


def test_country_name_unmapped_code_falls_back_to_code():
    assert country_display_name({"country": "AQ"}) == "AQ"


def test_country_name_missing():
    assert country_display_name({}) is None


def test_location_is_plain_country_name_only():
    out = format_location({"country": "JP", "city": "Tokyo"}, {}, True)
    assert out == "Japan"
    assert "\x1b" not in out  # no ANSI styling, no background badge


def test_location_offline_unchanged():
    assert format_location(None, {}, "") == "🔌 offline"
