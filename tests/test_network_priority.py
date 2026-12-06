"""Tests for deterministic geo-service selection in IPFetcher."""

from starship_network import IPFetcher

RESULTS = {
    "ipinfo.io": {"ip": "203.0.113.1", "country": "BR"},
    "ip-api.com": {"ip": "203.0.113.1", "country": "JP", "country_name": "Japan"},
    "ipify": {"ip": "203.0.113.1"},
    "ifconfig.co": {"ip": "203.0.113.1", "country": "US"},
}


def _fetcher_with(monkeypatch, results):
    fetcher = IPFetcher({}, None)
    monkeypatch.setattr(
        fetcher, "_fetch_service",
        lambda svc: results.get(svc["name"]),
    )
    return fetcher


def test_ip_api_wins_regardless_of_race(monkeypatch):
    fetcher = _fetcher_with(monkeypatch, RESULTS)
    result = fetcher.fetch_ip_info()
    assert result["country"] == "JP"
    assert result["country_name"] == "Japan"


def test_ipinfo_used_when_ip_api_missing(monkeypatch):
    results = {k: v for k, v in RESULTS.items() if k != "ip-api.com"}
    fetcher = _fetcher_with(monkeypatch, results)
    assert fetcher.fetch_ip_info()["country"] == "BR"


def test_ip_only_result_is_last_resort(monkeypatch):
    fetcher = _fetcher_with(monkeypatch, {"ipify": {"ip": "203.0.113.9"}})
    assert fetcher.fetch_ip_info() == {"ip": "203.0.113.9"}


def test_all_services_down_returns_none(monkeypatch):
    fetcher = _fetcher_with(monkeypatch, {})
    assert fetcher.fetch_ip_info() is None
