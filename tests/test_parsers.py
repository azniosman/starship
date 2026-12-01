"""Tests for the pure parsing/formatting helpers in starship_manager."""

from starship_manager import (
    _deep_merge_dicts,
    _is_valid_ip,
    _validate_config,
    country_to_flag,
    mask_ip_address,
    parse_ifconfig,
    parse_ip_api,
    parse_ipify,
    parse_ipinfo,
)


def test_is_valid_ip():
    assert _is_valid_ip("192.168.1.1") is True
    assert _is_valid_ip("2001:db8::1") is True
    assert _is_valid_ip("invalid") is False
    assert _is_valid_ip("999.1.1.1") is False
    assert _is_valid_ip("") is False


def test_deep_merge_dicts():
    base = {"a": 1, "b": {"c": 2, "d": 3}}
    override = {"b": {"c": 4}, "e": 5}
    assert _deep_merge_dicts(base, override) == {"a": 1, "b": {"c": 4, "d": 3}, "e": 5}
    # Inputs are not mutated
    assert base == {"a": 1, "b": {"c": 2, "d": 3}}


def test_parse_ipinfo():
    data = {
        "ip": "43.230.99.107",
        "country": "SG",
        "city": "Singapore",
        "region": "Central",
        "org": "ViewQwest",
        "timezone": "Asia/Singapore",
        "asn": {"asn": "AS18106", "name": "ViewQwest"},
    }
    out = parse_ipinfo(data)
    assert out["ip"] == "43.230.99.107"
    assert out["country"] == "SG"
    assert out["city"] == "Singapore"
    assert out["asn"] == {"id": "AS18106", "name": "ViewQwest"}


def test_parse_ipinfo_missing_asn():
    out = parse_ipinfo({"ip": "1.2.3.4", "country": "US"})
    assert out["asn"] == {"id": None, "name": None}


def test_parse_ip_api():
    data = {
        "query": "187.15.99.51",
        "countryCode": "KR",
        "city": "Seoul",
        "regionName": "Seoul",
        "org": "NordVPN",
        "as": "AS9009 M247 Europe SRL",
        "timezone": "Asia/Seoul",
    }
    out = parse_ip_api(data)
    assert out["ip"] == "187.15.99.51"
    assert out["country"] == "KR"
    assert out["asn"]["id"] == "AS9009"
    assert out["asn"]["name"] == "M247 Europe SRL"


def test_parse_ipify():
    assert parse_ipify({"ip": "1.2.3.4"}) == {"ip": "1.2.3.4"}
    assert parse_ipify({}) == {"ip": None}


def test_parse_ifconfig():
    data = {
        "ip": "1.2.3.4",
        "country_iso": "JP",
        "city": "Tokyo",
        "region_name": "Tokyo",
        "asn_org": "Example ISP",
        "asn": "AS12345",
        "timezone": "Asia/Tokyo",
    }
    out = parse_ifconfig(data)
    assert out["country"] == "JP"
    assert out["org"] == "Example ISP"
    assert out["asn"]["id"] == "AS12345"


def test_mask_ip_address_ipv4():
    assert mask_ip_address("192.168.1.100") == "192.168.1.x"
    assert mask_ip_address("43.230.99.107") == "43.230.99.x"


def test_mask_ip_address_ipv6():
    assert mask_ip_address("2001:db8::1") == "2001:db8::x"


def test_mask_ip_address_passthrough():
    assert mask_ip_address("invalid") == "invalid"
    assert mask_ip_address(None) is None
    assert mask_ip_address("") == ""


def test_country_to_flag():
    assert country_to_flag("SG") == "🇸🇬"
    assert country_to_flag("kr") == "🇰🇷"
    assert country_to_flag("invalid") == "🌐"
    assert country_to_flag(None) == "🌐"
    assert country_to_flag("S") == "🌐"


def test_validate_config_fixes_bad_values():
    cfg = {
        "cache_expiry": -5,
        "timeout": "soon",
        "max_retries": -1,
        "abuseipdb_enabled": "yes",
        "display_mode": "emoji",
        "logging": {"level": "CHATTY"},
    }
    out = _validate_config(cfg)
    assert out["cache_expiry"] > 0
    assert isinstance(out["timeout"], (int, float)) and out["timeout"] > 0
    assert out["max_retries"] >= 0
    assert out["abuseipdb_enabled"] is True
    assert out["display_mode"] in ("icons", "text")
    assert out["logging"]["level"] in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
