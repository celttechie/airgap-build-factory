#include "waypoint_filter.hpp"

#include <cassert>
#include <cmath>
#include <iostream>
#include <stdexcept>

int main() {
    using autonomy_nav::Waypoint;
    using autonomy_nav::smooth_waypoints;

    std::vector<Waypoint> track = {
        {32.7157, -117.1611, 100.0},
        {32.7257, -117.1511, 120.0},
        {32.7357, -117.1411, 140.0},
    };

    auto smoothed = smooth_waypoints(track, 0.5);
    assert(smoothed.size() == 3);
    assert(std::fabs(smoothed[0].alt_m - 100.0) < 1e-6);
    assert(std::fabs(smoothed[1].alt_m - 110.0) < 1e-6);
    assert(std::fabs(smoothed[2].alt_m - 125.0) < 1e-6);

    bool threw = false;
    try {
        (void)smooth_waypoints(track, 0.0);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    std::cout << "PASS: test_waypoint_filter (3 assertions)\n";
    return 0;
}
