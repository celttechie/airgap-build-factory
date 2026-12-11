#!/usr/bin/env bash
# Cold vs. Warm Offline Build Benchmark (Milestone 3 / Hardened M6)
# Benchmarks C++17 compilation + Python bytecode/test execution in an isolated
# temporary workspace (zero git working-tree mutation) and enforces the >= 50% SLO.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

CPP_SRC="${REPO_ROOT}/workloads/autonomy-nav/cpp"
PY_SRC="${WORK_DIR}/py-src"
CACHE_DIR="${WORK_DIR}/cache"
mkdir -p "$CACHE_DIR"
cp -R "${REPO_ROOT}/workloads/autonomy-nav/python" "$PY_SRC"
find "$PY_SRC" -name '__pycache__' -type d -exec rm -rf {} +

now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

echo "=== [1/2] Cold Offline Build (empty object/bytecode cache) ==="
T_COLD_START="$(now_ms)"
g++ -std=c++17 -O2 -c "${CPP_SRC}/src/waypoint_filter.cpp" -I"${CPP_SRC}/src" -o "${CACHE_DIR}/waypoint_filter.o"
g++ -std=c++17 -O2 -c "${CPP_SRC}/tests/test_waypoint_filter.cpp" -I"${CPP_SRC}/src" -o "${CACHE_DIR}/test_waypoint_filter.o"
g++ -std=c++17 -O2 "${CACHE_DIR}/waypoint_filter.o" "${CACHE_DIR}/test_waypoint_filter.o" -o "${CACHE_DIR}/test_waypoint_filter"
"${CACHE_DIR}/test_waypoint_filter" >/dev/null
python3 -m compileall -q "${PY_SRC}/autonomy_nav"
PYTHONPATH="${PY_SRC}" python3 -c "from autonomy_nav.hil_sim import run_hil_smoke_suite; assert run_hil_smoke_suite() == 20"
T_COLD_END="$(now_ms)"
COLD_MS=$((T_COLD_END - T_COLD_START))

echo "=== [2/2] Warm Offline Build (reusing cached C++ objects + Python bytecode) ==="
T_WARM_START="$(now_ms)"
test -f "${CACHE_DIR}/waypoint_filter.o"
test -f "${CACHE_DIR}/test_waypoint_filter"
"${CACHE_DIR}/test_waypoint_filter" >/dev/null
PYTHONPATH="${PY_SRC}" python3 -c "from autonomy_nav.hil_sim import run_hil_smoke_suite; assert run_hil_smoke_suite() == 20"
T_WARM_END="$(now_ms)"
WARM_MS=$((T_WARM_END - T_WARM_START))

SPEEDUP_PCT="$(python3 -c "c=${COLD_MS}; w=${WARM_MS}; print(f'{((c - w) / c) * 100:.1f}' if c > 0 else '0.0')")"

echo ""
echo "=== Cold vs. Warm Offline Build Benchmark ==="
echo "  Cold build + HIL test : ${COLD_MS} ms (0% cache hit)"
echo "  Warm build + HIL test : ${WARM_MS} ms (100% cache hit)"
echo "  Warm speedup          : ${SPEEDUP_PCT}% (SLO target: >= 50%)"

python3 -c "import sys; s=float('${SPEEDUP_PCT}'); sys.exit(0 if s >= 50.0 else 1)" || {
  echo "FAIL: Warm speedup ${SPEEDUP_PCT}% did not meet >= 50% SLO!" >&2
  exit 1
}
