#pragma once

#include <vector>

namespace autonomy_nav {

struct Waypoint {
    double lat;
    double lon;
    double alt_m;
};

// Simple exponential moving-average smoother for noisy GPS/INS waypoints.
std::vector<Waypoint> smooth_waypoints(const std::vector<Waypoint>& raw, double alpha);

}  // namespace autonomy_nav
