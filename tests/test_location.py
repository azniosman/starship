"""Tests for the blinking country-name location segment."""

from starship_manager import blink_text, country_display_name, format_location


def test_blink_alternates_each_second():
    assert blink_text("Japan", now=0) == "Japan"
    assert blink_text("Japan", now=2) == "Japan"
    assert blink_text("Japan", now=1) == "     "
    assert blink_text("Japan", now=3) == "     "


def test_blink_preserves_width():
    assert len(blink_text("Singapore", now=1)) == len("Singapore")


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


def test_location_is_country_name_only():
    out = format_location({"country": "JP", "city": "Tokyo"}, {}, True)
    assert out in ("Japan", "     ")  # blinking; no flag, globe or city


def test_location_offline_unchanged():
    assert format_location(None, {}, "") == "🔌 offline"
