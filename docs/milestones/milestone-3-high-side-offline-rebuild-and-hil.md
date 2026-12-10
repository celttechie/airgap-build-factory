# Milestone 3: High-Side Offline Rebuild Factory & Automated HIL/Sim Validation

**Goal:** Stand up the completely offline High-Side build factory (Gitea, Zot OCI registry, offline PyPI & Conan mirrors, ephemeral K8s runners) and prove deterministic source-to-image rebuilds + concrete automated simulation/HIL validation with zero internet access.

## Deliverables / Issues
1. **Deploy High-Side Offline Infrastructure**
   - Deploy High-Side Gitea, `Zot` offline OCI registry, and offline `pip` + `Conan` package mirrors inside `high-side`.
   - Wire `cds-guard` ingest stage to push verified git bundles, OCI images, and package caches into High-Side services.
2. **Offline Ephemeral K8s Rebuild & Concrete HIL/SITL Validation Pipeline**
   - Mirror CI workflow in High-Side Gitea using ephemeral K8s runners configured exclusively against internal registries/mirrors (`PIP_NO_INDEX=1`, local Conan remote).
   - Execute two concrete autonomy workloads completely offline:
     - **Python Autonomy Telemetry Workload ([`tactical-edge-gateway`](https://github.com/celttechie/tactical-edge-gateway)):** Deterministic synthetic MAVLink + ROS2/DDS -> Cursor on Target (CoT) flight/ground track injection and DIL radio outage/recovery store-and-forward assertions, emitting JUnit XML.
     - **C++ (`Conan`/`CMake`) Validation Module:** Minimal compiled telemetry/kinematics test target proving offline C++ dependency resolution and unit testing.
3. **Build Caching & DevEx Latency Benchmark**
   - Measure and document cold vs. warm build/test cycle times and cache hit rates across ephemeral runners (targeting `>= 50%` warm-build speedup and `>= 85%` offline cache hit rate).

## Acceptance Criteria
- Full source-to-container rebuild (Python + C++ Conan) and automated HIL/SITL simulation suite pass inside `high-side` while `verify-airgap` confirms zero external egress.
- Cold vs. warm benchmark numbers are recorded in the repository documentation.
