"""Unit tests for autonomy_nav.planner."""

import pytest
from autonomy_nav.planner import GeoPoint, haversine_m, plan_mission


def test_haversine_zero_distance() -> None:
    pt = GeoPoint(32.7157, -117.1611, 120.0)
    assert haversine_m(pt, pt) == pytest.approx(0.0, abs=1e-6)


def test_plan_mission_computes_legs_and_eta() -> None:
    wps = [
        GeoPoint(32.7157, -117.1611, 100.0),
        GeoPoint(32.7257, -117.1611, 150.0),
        GeoPoint(32.7357, -117.1611, 200.0),
    ]
    legs = plan_mission(wps, cruise_speed_mps=20.0)
    assert len(legs) == 2
    assert legs[0].distance_m == pytest.approx(1111.95, rel=0.01)
    assert legs[0].eta_seconds == pytest.approx(55.6, rel=0.02)


def test_plan_mission_rejects_out_of_corridor_altitude() -> None:
    wps = [
        GeoPoint(32.7157, -117.1611, 10.0),
        GeoPoint(32.7257, -117.1611, 150.0),
    ]
    with pytest.raises(ValueError, match="outside corridor"):
        plan_mission(wps)
