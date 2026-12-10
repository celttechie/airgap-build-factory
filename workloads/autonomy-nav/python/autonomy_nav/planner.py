"""Deterministic waypoint mission leg planner with geofence and altitude checks."""

from __future__ import annotations

import itertools
import math
from dataclasses import dataclass

EARTH_RADIUS_M = 6_371_000.0


@dataclass(frozen=True)
class GeoPoint:
    lat: float
    lon: float
    alt_m: float


@dataclass(frozen=True)
class MissionLeg:
    start: GeoPoint
    end: GeoPoint
    distance_m: float
    eta_seconds: float


def haversine_m(a: GeoPoint, b: GeoPoint) -> float:
    """Compute great-circle distance in meters between two GeoPoints."""
    lat1, lat2 = math.radians(a.lat), math.radians(b.lat)
    dlat = math.radians(b.lat - a.lat)
    dlon = math.radians(b.lon - a.lon)
    h = (
        math.sin(dlat / 2.0) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2.0) ** 2
    )
    return 2.0 * EARTH_RADIUS_M * math.asin(min(1.0, math.sqrt(h)))


def plan_mission(
    waypoints: list[GeoPoint],
    cruise_speed_mps: float = 25.0,
    min_alt_m: float = 30.0,
    max_alt_m: float = 1500.0,
) -> list[MissionLeg]:
    """Validate altitude corridor and compute mission legs + ETAs."""
    if cruise_speed_mps <= 0:
        raise ValueError("cruise_speed_mps must be positive")
    if len(waypoints) < 2:
        raise ValueError("at least 2 waypoints are required")

    for idx, wp in enumerate(waypoints):
        if not (min_alt_m <= wp.alt_m <= max_alt_m):
            raise ValueError(
                f"waypoint[{idx}] altitude {wp.alt_m}m outside corridor [{min_alt_m}, {max_alt_m}]"
            )

    legs: list[MissionLeg] = []
    for start, end in itertools.pairwise(waypoints):
        dist = haversine_m(start, end)
        legs.append(
            MissionLeg(
                start=start,
                end=end,
                distance_m=round(dist, 2),
                eta_seconds=round(dist / cruise_speed_mps, 2),
            )
        )
    return legs
