"""Tests for the rotating-globe animation in the location segment."""

from starship_manager import GLOBE_FRAMES, format_location, rotating_globe


def test_globe_cycles_through_all_frames():
    frames = [rotating_globe(now=t) for t in (0, 1, 2)]
    assert frames == list(GLOBE_FRAMES)


def test_globe_wraps_around():
    assert rotating_globe(now=3) == rotating_globe(now=0)
    assert rotating_globe(now=61) == rotating_globe(now=1)


def test_globe_fractional_seconds_stay_on_frame():
    assert rotating_globe(now=1.2) == rotating_globe(now=1.9)


def test_location_segment_has_globe_flag_and_city():
    out = format_location({"country": "JP", "city": "Tokyo"}, {}, True)
    globe, flag, city = out.split(" ", 2)
    assert globe in GLOBE_FRAMES
    assert flag == "🇯🇵"
    assert city == "Tokyo"


def test_location_offline_unchanged():
    assert format_location(None, {}, "") == "🔌 offline"
