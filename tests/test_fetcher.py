"""The IP fetcher must prefer geo-complete results over ipify's IP-only one."""

import time

from starship_network import IPFetcher


def _fetcher_with_stub(monkeypatch, results_by_name, delays=None):
    fetcher = IPFetcher({"timeout": 3, "max_retries": 0})

    def stub(self, service):
        name = service["name"]
        delay = (delays or {}).get(name, 0)
        if delay:
            time.sleep(delay)
        return results_by_name.get(name)

    monkeypatch.setattr(IPFetcher, "_fetch_service", stub)
    return fetcher


def test_geo_result_beats_faster_ip_only(monkeypatch):
    fetcher = _fetcher_with_stub(
        monkeypatch,
        {
            "ipify": {"ip": "187.15.99.51"},
            "ipinfo.io": {"ip": "187.15.99.51", "country": "KR", "city": "Seoul"},
            "ip-api.com": None,
            "ifconfig.co": None,
        },
        delays={"ipinfo.io": 0.2},  # ipify finishes first, geo must still win
    )
    out = fetcher.fetch_ip_info()
    assert out is not None
    assert out.get("country") == "KR"


def test_ip_only_is_fallback(monkeypatch):
    fetcher = _fetcher_with_stub(
        monkeypatch,
        {
            "ipify": {"ip": "1.2.3.4"},
            "ipinfo.io": None,
            "ip-api.com": None,
            "ifconfig.co": None,
        },
    )
    out = fetcher.fetch_ip_info()
    assert out == {"ip": "1.2.3.4"}


def test_all_fail_returns_none(monkeypatch):
    fetcher = _fetcher_with_stub(monkeypatch, {})
    assert fetcher.fetch_ip_info() is None
