"""Table-driven tests for the egress classifier."""

from starship_manager import classify_egress

EGRESS = {
    "home_country": "SG",
    "home_isp_keywords": ["ViewQwest"],
    "expected_exit_country": "KR",
    "home_gateway_ips": ["10.0.0.1"],
}

HOME_ISP = {"country": "SG", "org": "ViewQwest Pte Ltd", "asn": {"id": "AS18106", "name": "ViewQwest"}}
KR_EXIT = {"country": "KR", "org": "M247 Europe SRL", "asn": {"id": "AS9009", "name": "M247"}}
OTHER = {"country": "JP", "org": "Some ISP", "asn": {"id": "AS0000", "name": "Other"}}


def test_local_vpn_wins():
    assert classify_egress(HOME_ISP, True, EGRESS, True) == "APP"
    assert classify_egress(None, True, EGRESS, None) == "APP"


def test_no_data_is_unknown():
    assert classify_egress(None, False, EGRESS, True) == "UNKNOWN"
    assert classify_egress({}, False, EGRESS, True) == "UNKNOWN"
    assert classify_egress({"org": "x"}, False, EGRESS, True) == "UNKNOWN"


def test_gateway_tunnel_at_home():
    # At home, exit in the expected country via a non-home ISP = gateway VPN.
    assert classify_egress(KR_EXIT, False, EGRESS, True) == "GW"


def test_leak_at_home():
    # At home but the public IP is the home ISP in the home country:
    # the gateway tunnel is down and traffic is leaving unprotected.
    assert classify_egress(HOME_ISP, False, EGRESS, True) == "LEAK"


def test_other_country_at_home_counts_as_gateway():
    assert classify_egress(OTHER, False, EGRESS, True) == "GW"


def test_away_from_home():
    # Same home-ISP exit while away is just a direct connection.
    assert classify_egress(HOME_ISP, False, EGRESS, False) == "DIRECT"
    # Expected exit country while away still reads as a tunnel exit.
    assert classify_egress(KR_EXIT, False, EGRESS, False) == "GW"
    # Unknown home state behaves like away.
    assert classify_egress(HOME_ISP, False, EGRESS, None) == "DIRECT"


def test_no_expected_exit_configured():
    cfg = {"home_country": "SG", "home_isp_keywords": ["ViewQwest"]}
    assert classify_egress(HOME_ISP, False, cfg, True) == "DIRECT"


def test_empty_config():
    # With no reference points at all, nothing can be called a tunnel exit.
    assert classify_egress(HOME_ISP, False, {}, None) == "DIRECT"
    assert classify_egress(KR_EXIT, False, None, None) == "DIRECT"
