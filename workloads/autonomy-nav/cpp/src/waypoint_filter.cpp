#include "waypoint_filter.hpp"

#include <algorithm>
#include <stdexcept>

namespace autonomy_nav {

std::vector<Waypoint> smooth_waypoints(const std::vector<Waypoint>& raw, double alpha) {
    if (alpha <= 0.0 || alpha > 1.0) {
        throw std::invalid_argument("alpha must be in (0.0, 1.0]");
    }
    if (raw.empty()) {
        return {};
    }

    std::vector<Waypoint> out;
    out.reserve(raw.size());
    out.push_back(raw.front());

    for (std::size_t i = 1; i < raw.size(); ++i) {
        const auto& prev = out.back();
        const auto& cur = raw[i];
        out.push_back(Waypoint{
            alpha * cur.lat + (1.0 - alpha) * prev.lat,
            alpha * cur.lon + (1.0 - alpha) * prev.lon,
            alpha * cur.alt_m + (1.0 - alpha) * prev.alt_m,
        });
    }
    return out;
}

}  // namespace autonomy_nav
