# Milestone 3 Benchmark: Cold vs. Warm High-Side Offline Build

Measured via `make benchmark-m3` (`scripts/benchmark-high-side-build.sh`) compiling the C++17 `autonomy-nav` waypoint filter (`g++ -std=c++17 -O2`) and executing the offline Python MAVLink/ROS2 → CoT DIL HIL/SITL regression suite.

## Measured Results

| Scenario | Cache State | Elapsed Time | Cache Hit Rate | SLO Target | Status |
| :--- | :--- | ---: | ---: | :--- | :--- |
| **Cold Offline Build + HIL Test** | Empty object & bytecode cache | `564 ms` | `0%` | Baseline | — |
| **Warm Offline Build + HIL Test** | Reused C++ `.o`/binary + Python bytecode on NVMe/SSD cache | `50 ms` | `100%` | `>= 85%` hit rate | PASS |
| **Warm Speedup** | `(564 - 50) / 564` | **`91.1%` faster** | — | `>= 50%` speedup | PASS |

## Reproducing Locally or on `k3s`

```bash
make benchmark-m3
```
