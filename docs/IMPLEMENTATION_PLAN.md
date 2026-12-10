# Implementation Plan — Air-Gapped Build Factory (`airgap-build-factory`)

## 1. Mission & Problem Statement

Defense and autonomous systems engineering teams develop rapidly on unclassified ("low-side") networks but must build, test, accredit, and deploy mission-critical software inside classified, air-gapped ("high-side") enclaves. Manual artifact handoffs, missing transitive dependencies (`pip`, `Conan`/C++, OCI base layers), unverified supply chains, slow build feedback loops, and manual RMF/STIG audits stall engineering velocity.

This repository implements an end-to-end, reproducible **Two-Enclave Air-Gapped Build Factory** on Kubernetes (`k3s`) that solves all five operational challenges:

1. **Deterministic Low-Side -> High-Side Mirroring:** Identical declarative CI/CD pipelines running across both enclaves.
2. **Controlled Cross-Domain (CDS) Transfer:** Automated cryptographic verification (`cosign`), SBOM generation (`syft`), CVE gating (`trivy`), and auditable transfer of git bundles, OCI images, and `pip` + `Conan` dependency caches.
3. **100% Offline High-Side Rebuild & HIL/Simulation Validation:** Ephemeral Kubernetes build runners operating under a strict **zero-egress NetworkPolicy**, proving reproducible offline builds and automated simulation/HIL test execution.
4. **Build System Observability & Modern Compliance-as-Code:** Prometheus + Grafana dashboards for DevEx/build velocity alongside **Kyverno** (offline Cosign signature verification + Kubernetes DISA STIG admission control) and **OpenSCAP + MITRE SAF** (host/image DISA STIG XCCDF scanning normalized into ISSO-ready HDF JSON & `.ckl` checklists).
5. **Air-Gapped Agentic Build-Failure Triage:** A local-LLM service (running on an internal GPU/inference node via Ollama/vLLM) that analyzes failed high-side build logs + `git diff` + commit author and posts structured root-cause diagnostics directly back to the responsible engineer—with zero external internet calls.

---

## 2. Architecture Decisions

- **[ADR-0001](adr/0001-two-enclave-airgap-architecture.md):** Namespace-isolated two-enclave simulation on bare-metal `k3s` with verifiable zero-egress NetworkPolicies (`high-side` cannot resolve external DNS or reach WAN IPs).
- **[ADR-0002](adr/0002-kyverno-openscap-mitre-saf-compliance.md):** Layered compliance-as-code using **Kyverno + OpenSCAP + MITRE SAF** (replacing deprecated Lula v1) to align with active CNCF and DoD RMF/eMASS workflows.
- **[ADR-0003](adr/0003-bare-metal-provisioning-and-multi-enclave-portability.md):** Bare-metal host lifecycle, OS-root vs. NVMe storage isolation, and 1:1 portability to physically air-gapped multi-enclave datacenter clusters.
- **Primary Sample Workloads:**
  - A lightweight hybrid **Python (`pip`) + C++ (`Conan`/`CMake`)** autonomy test workload inside `workloads/` to prove polyglot dependency mirroring.
  - Integration target for [`tactical-edge-gateway`](https://github.com/celttechie/tactical-edge-gateway) (Option A Milestones 6–7) as a real-world MAVLink/ROS2 -> CoT DIL simulation payload.

---

## 3. Real-World Cross-Domain Solution (CDS) Realism

Production classified environments rely on accredited hardware/software Cross-Domain Solutions (e.g., **Owl Cyber Defense** hardware data diodes, **Forcepoint** Trusted Gateway System, or NCDSMO Raise-the-Bar guards) to enforce physical/electrical one-way transfer and deep content inspection. `cds-guard` is intentionally designed to model the **automated software-supply-chain transfer controls** that sit directly on top of a CDS boundary:

| Control Layer | Production Accredited CDS (Owl / Forcepoint / RTB) | Simulated `cds-guard` in This Repo |
| :--- | :--- | :--- |
| **Physical / Network Boundary** | Hardware optical data diode / dual-homed accredited guard hardware | Kubernetes `high-side` default-deny egress `NetworkPolicy` + isolated transfer staging PVC |
| **Cryptographic Provenance** | PKI / digital signature validation before high-side release | Offline `cosign` public-key signature verification + SHA-256 manifest verification |
| **Content & Policy Inspection** | AV/malware scanning, dirty-word/schema filters, file-type allowlisting | CycloneDX SBOM presence check, Trivy zero-CRITICAL CVE policy gate, file/bundle manifest allowlist |
| **Accountability & Audit** | Tamper-evident SIEM/syslog transfer audit records (NIST AU-2 / AU-9) | Append-only JSONL audit log capturing bundle digest, pass/fail verdict, policy reasons, and timestamp |

---

## 4. Target DevEx & Reliability SLOs

| Metric | Target SLO | Measured Where |
| :--- | :--- | :--- |
| **Air-Gap Egress Leakage** | `0` external DNS/TCP packets permitted | `scripts/verify-airgap.sh` (CI & runtime) |
| **`cds-guard` Verification Latency** | `< 15s` per transfer bundle | `cds-guard` Prometheus histogram |
| **Warm vs. Cold High-Side Build Speedup** | `>= 50%` faster warm rebuilds | Milestone 3 benchmark & Grafana dashboard |
| **Offline Dependency Cache Hit Rate** | `>= 85%` (`pip` / `Conan` / OCI layers) | Prometheus / Grafana Build Factory dashboard |
| **Offline Agentic Time-to-RCA** | `< 30s` from webhook to PR/commit comment | `triage-agent` Prometheus histogram |

---

## 5. Phased Delivery Roadmap

### Milestone 1: Two-Enclave K3s Foundation & Zero-Egress Boundary
- Provision `low-side`, `cds-gate`, and `high-side` namespaces on `k3s` with dedicated non-root NVMe/SSD StorageClass bindings.
- Enforce default-deny egress `NetworkPolicy` in `high-side` allowing only intra-namespace traffic (offline registry, offline package mirror, local Gitea, local LLM).
- Write automated **Air-Gap Proof Test** (`scripts/verify-airgap.sh`) proving external DNS/HTTP/TCP egress fails from `high-side` runner pods while internal builds succeed.

### Milestone 2: Low-Side CI/CD, Polyglot Dependency Caching & CDS Gate
- Deploy Low-Side Gitea + ephemeral K8s Actions runners.
- Build a low-side pipeline that fetches `pip` wheels, `Conan` C++ packages, and container base images, generates CycloneDX SBOMs (`syft`), runs `trivy` vulnerability scans, signs with `cosign`, and emits a self-contained CDS bundle + SHA-256 manifest.
- Implement `cds-guard` (Python CLI/service) to validate signatures, enforce zero-CRITICAL CVE policy, write a JSONL immutable audit log, and ingest verified artifacts into `high-side`.

### Milestone 3: High-Side Offline Rebuild Factory & HIL/Sim CI
- Deploy High-Side Gitea, offline OCI registry (`Zot`), offline PyPI (`devpi`/simple index), and offline `Conan` remote inside `high-side`.
- Mirror repository & CI workflows from `cds-guard` output; trigger an ephemeral K8s runner inside `high-side` to compile, build container images, and execute automated **SITL/HIL simulation validation** (`tactical-edge-gateway` synthetic MAVLink/ROS2 -> CoT DIL outage/recovery suite + C++ `Conan`/`CMake` unit tests) with zero internet access.
- Benchmark cold vs. warm build times to quantify DevEx cache-hit improvements.

### Milestone 4: Observability & Compliance-as-Code (Kyverno + OpenSCAP + MITRE SAF)
- Export build duration, runner queue wait time, cache hit rate, and CDS transfer pass/fail metrics to Prometheus.
- Provision a Grafana **Build Factory Health & DevEx** dashboard as code (JSON ConfigMap).
- Deploy **Kyverno** in `high-side` to enforce offline **Cosign image signature verification**, SBOM attestation checks, and Kubernetes DISA STIG hardening rules (`PolicyReport` CRDs).
- Integrate **OpenSCAP** (`ComplianceAsCode/content` DISA STIG XCCDF profiles) + **MITRE SAF** (`saf` CLI) into CI to emit ISSO-ready **HDF JSON** and DISA **`.ckl`** checklists mapped to NIST SP 800-53 / 800-171.

### Milestone 5: Air-Gapped Agentic Build-Failure Triage
- Deploy local inference endpoint (Ollama/vLLM on internal GPU/compute host) reachable from `high-side` over an explicit internal NetworkPolicy rule.
- Build `triage-agent` (FastAPI/Python): receives Gitea Actions failure webhooks, pulls the failing job log + offending commit diff + author metadata, classifies failure category (`dependency-drift`, `compiler-error`, `sim-test-regression`, `compliance-gate`), and posts an actionable RCA + suggested fix tagging the responsible engineer.
- Validate end-to-end with 3 injected failure scenarios (missing offline wheel, broken unit/sim test, failed Trivy/Kyverno compliance gate).

---

## 6. Definition of Done (Portfolio Verification)
- Single `make verify-all` command proves:
  1. `high-side` egress is blocked (air-gap invariant).
  2. Low-side -> `cds-guard` -> high-side transfer succeeds with valid signature and rejects tampered/high-CVE bundles.
  3. High-side rebuild + HIL simulation test passes 100% offline.
  4. Injected build failure triggers offline LLM RCA comment within `< 30s`.
  5. Grafana dashboard, Kyverno `PolicyReport` (Cosign + K8s STIG), and MITRE SAF `.ckl`/HDF evidence bundle generate cleanly.
