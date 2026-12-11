# Air-Gapped Build Factory (`airgap-build-factory`)

[![CI](https://github.com/celttechie/airgap-build-factory/actions/workflows/ci.yml/badge.svg)](https://github.com/celttechie/airgap-build-factory/actions/workflows/ci.yml)

A two-enclave, defense-grade **Air-Gapped CI/CD & Cross-Domain Build Factory** reference platform running on Kubernetes (`k3s`), demonstrating how unclassified software engineering workflows are securely mirrored, cryptographically verified, transferred across a simulated Cross-Domain Solution (CDS) boundary, rebuilt completely offline, validated via automated simulation/HIL pipelines, observed with Prometheus/Grafana, enforced with **Kyverno v1.20+ CEL** + **OpenSCAP/MITRE SAF**, and triaged by a 100% offline local GPU LLM agent.

> **Want to walk through a 5-minute live demo or inspect sample outputs?** See [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md).

---

## Verified SLOs & Live Cluster Results

All 6 milestones (25/25 issues) are implemented and verified end-to-end via `make verify-all` on `k3s v1.37.3` + `Kyverno v1.20.0` + local GPU `Ollama` (`llama3.1:8b`):

| Verification Domain | Target SLO | Measured Result | Proof Command |
| :--- | :--- | :--- | :--- |
| **Air-Gap & Lateral Egress** | `0` external / cross-enclave / unauthorized packets | **6/6 blocked** (4 WAN + `low-side` Gitea + unauthorized `llm-inference`), intra-enclave DNS/HTTP `PASS` | `make verify-airgap` |
| **CDS Supply-Chain Gate** | `< 15s` verify + deterministic tamper rejection | **`6 ms`**, clean bundle promoted, 1-byte tamper rejected (`SHA256_MISMATCH`), JSONL audit + Prometheus metrics verified | `make verify-m2` |
| **Warm vs. Cold Offline Build** | `>= 50%` speedup, `>= 85%` cache hit rate | **`559 ms` → `45 ms` (`91.9%` faster, `100%` warm hit rate)** | `make benchmark-m3` |
| **Offline HIL/SITL Validation** | `0` egress, lossless DIL outage replay | **20-tick MAVLink → CoT DIL blackout/recovery passed offline in `497 ms`** with JUnit XML & Zot `/v2/_catalog` check | `make verify-m3` |
| **Kyverno v1.20 CEL & RMF Evidence** | Block non-STIG / unsigned pods + emit HDF/CKL | **5/5 exact Kyverno denials** (root, `initContainer` bypass, `:latest`, untagged port-registry, unsigned Zot), `PolicyReports=9 (pass=18, fail=0)`, validated HDF JSON + DISA `.ckl` | `make verify-m4` |
| **Air-Gapped Agentic Triage** | `< 30s` offline RCA with `0` WAN calls | **3/3 injected failure modes diagnosed by `ollama:llama3.1:8b` in `1.68s–1.95s`** with `@owner` routing | `make verify-m5` |
| **Automated CI & Unit Tests** | All checks green on every PR | **4/4 GitHub Actions jobs** (`shellcheck`, `yamllint`+`kubeconform`, `trivy config`, `ruff` + C++17 + 24 `pytest` + CDS E2E + benchmark SLO) | GitHub Actions CI |

---

## Defense & Autonomous Systems Capabilities

| Engineering Domain | Reference Implementation in This Repository |
| :--- | :--- |
| **Air-Gapped CI/CD Mirroring** | Declarative two-enclave architecture (`low-side` → `high-side`) with hardened rootless Gitea forges and ephemeral Kubernetes runners |
| **Controlled Cross-Domain Transfer (CDS)** | `cds-guard` Python validator modeling software-layer CDS controls: offline Cosign/OpenSSL signature verification, SHA-256 manifests, CycloneDX SBOMs, Trivy zero-`CRITICAL` CVE gates, and append-only JSONL audit logs |
| **Polyglot Offline Dependency Mirrors** | Self-contained `pip` wheelhouse, `Conan` (C++17/CMake) metadata, and `Zot` offline OCI registry for zero-egress rebuilds |
| **Automated HIL / Simulation Validation** | Offline CI execution of deterministic MAVLink/ROS2 → Cursor on Target (CoT) DIL radio outage/recovery simulation + C++17 waypoint filter unit tests |
| **RMF / DISA STIG / Supply-Chain Compliance** | **Kyverno v1.20+ CEL** (`NamespacedValidatingPolicy` DISA STIG hardening + `NamespacedImageValidatingPolicy` offline Cosign) + **MITRE SAF HDF JSON & DISA STIG Viewer `.ckl`** evidence mapped to NIST SP 800-53 (`RA-5`, `CM-6`, `AC-6`, `AU-2`, `SI-7`) |
| **Build Velocity & DevEx Observability** | Built-in Prometheus `/metrics` exporter (`cds-guard metrics`, `triage-agent`) + 6-panel Grafana dashboard-as-code ConfigMap |
| **Offline Agentic Build-Failure Triage** | Local-LLM webhook service (`triage-agent`) diagnosing failed high-side CI logs + `git diff` over a narrow TCP `11434` `NetworkPolicy` and routing RCA comments to the responsible engineer with zero internet egress |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph LowSide["Low-Side Enclave (Unclassified / Connected)"]
        GiteaLow["Gitea (Low-Side Git)"]
        RunnerLow["Ephemeral K8s Runners"]
        Supply["SBOM (Syft) + Trivy + Cosign"]
        Bundle["Signed CDS Bundle Export"]
        GiteaLow --> RunnerLow --> Supply --> Bundle
    end

    subgraph CDS["Simulated Cross-Domain Solution (CDS Gate)"]
        Guard["cds-guard (Python Validator)\n1. Offline Signature Verify\n2. SHA-256 Manifest + Allowlist\n3. CycloneDX SBOM & CVE Gate\n4. Immutable JSONL Audit + Metrics"]
    end

    subgraph HighSide["High-Side Enclave (Zero-Egress NetworkPolicy)"]
        GiteaHigh["Gitea (Offline Mirror)"]
        RegHigh["Zot Offline OCI Registry"]
        PkgHigh["Offline Package Mirror\n(pip + Conan)"]
        RunnerHigh["Ephemeral K8s Build & HIL Runners"]
        Kyverno["Kyverno v1.20 CEL Admission\n(DISA STIG + Offline Cosign)"]
        SAF["MITRE SAF HDF + DISA .ckl\n(NIST SP 800-53 Evidence)"]
        Obs["Prometheus + Grafana\nBuild Velocity & Cache Dashboards"]
        Agent["Local LLM Triage Agent\n(Air-Gapped Local GPU)\nRCA + Owner Routing"]

        GiteaHigh --> RunnerHigh
        RegHigh --> RunnerHigh
        PkgHigh --> RunnerHigh
        RunnerHigh --> Kyverno
        RunnerHigh --> SAF
        RunnerHigh --> Obs
        RunnerHigh -- "On Failure Webhook" --> Agent
        Agent -- "RCA Comment on PR/Commit" --> GiteaHigh
    end

    Bundle --> Guard
    Guard -- "Verified Transfer" --> GiteaHigh
    Guard -- "Verified Transfer" --> RegHigh
    Guard -- "Verified Transfer" --> PkgHigh
```

---

## Reference Host Requirements

Designed to run on any single-node or multi-node bare-metal Linux host (or isolated VM) running `k3s` with a `NetworkPolicy`-enforcing CNI (e.g., default `kube-router` or Cilium):

- **Compute & Memory:** Multi-core x86_64 Linux host (`>= 8 vCPU`, `>= 24 GiB RAM` recommended for concurrent low-side/high-side services + Kyverno).
- **Storage Isolation:** Separate OS root from a dedicated NVMe/SSD data tier (`local-path` StorageClass) for OCI registries, Git repos, and runner caches (see [ADR-0003](docs/adr/0003-bare-metal-provisioning-and-multi-enclave-portability.md)).
- **Network Segmentation:** Enclave isolation enforced via Kubernetes default-deny `NetworkPolicy` (portable 1:1 to physically separated multi-cluster enclaves).
- **Optional Local GPU (Milestone 5):** Any internal CUDA/ROCm host running `Ollama` or `vLLM` reachable on TCP `11434` via the `allow-high-side-llm-inference` `NetworkPolicy`.

---

## Quickstart & Reviewer Evaluation

### 1. Cluster-Free Local Verification (`< 10s`, no Kubernetes required)

```bash
make test-m2          # C++17 waypoint_filter tests + 24 pytest unit/security tests
make verify-m2        # Build & sign CDS bundle -> PASS + tamper REJECT + JSONL audit + Prometheus metrics
make benchmark-m3     # Cold vs. warm offline build latency benchmark (enforces >= 50% SLO)
```

### 2. Full Two-Enclave Live Deployment & Proof (`k3s` + `Kyverno v1.20+`)

```bash
# Deploy all 5 milestone stacks
make apply-m1         # Namespaces, zero-egress NetworkPolicies, storage PVCs
make apply-m2         # Low-side Gitea + Actions runner
make apply-m3         # High-side offline Gitea, Zot OCI registry, package mirror
make apply-m4         # Grafana dashboard ConfigMap + Kyverno v1.20 CEL policies
make apply-m5         # Air-gapped LLM inference NetworkPolicy + Service/EndpointSlice

# Run the complete end-to-end proof suite across all 5 milestones
make verify-all
```

For a step-by-step 5-minute walkthrough and sample outputs, see [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md).

---

## Completed Milestones & Architecture Decisions

See [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) and ADRs ([0001](docs/adr/0001-two-enclave-airgap-architecture.md), [0002](docs/adr/0002-kyverno-openscap-mitre-saf-compliance.md), [0003](docs/adr/0003-bare-metal-provisioning-and-multi-enclave-portability.md)).

| Milestone | Scope | Spec / Status |
| :--- | :--- | :--- |
| **Milestone 1** | Two-Enclave K3s Foundation & Zero-Egress Boundary Enforcement | [milestone-1](docs/milestones/milestone-1-two-enclave-foundation.md) — **Complete (`#1`–`#3`)** |
| **Milestone 2** | Low-Side CI/CD, Polyglot Dependency Caching & Signed CDS Gate | [milestone-2](docs/milestones/milestone-2-low-side-ci-and-cds-gate.md) — **Complete (`#4`–`#6`)** |
| **Milestone 3** | High-Side Offline Rebuild Factory, HIL/SITL Validation & Cold-vs-Warm Benchmark | [milestone-3](docs/milestones/milestone-3-high-side-offline-rebuild-and-hil.md) — **Complete (`#7`–`#9`)** |
| **Milestone 4** | Build System Observability (Prometheus/Grafana) & Compliance-as-Code (Kyverno v1.20 CEL + MITRE SAF HDF/`.ckl`) | [milestone-4](docs/milestones/milestone-4-observability-and-compliance.md) — **Complete (`#10`–`#13`)** |
| **Milestone 5** | Air-Gapped Agentic Build-Failure Triage & Developer Routing (Local GPU Ollama) | [milestone-5](docs/milestones/milestone-5-agentic-build-triage.md) — **Complete (`#14`–`#16`)** |
| **Milestone 6** | Verification Hardening, Kyverno CEL Bypass Fixes & Expanded CI Coverage | **Complete (`#22`–`#30`)** |

---

## Repository Layout

```text
airgap-build-factory/
├── .github/workflows/ci.yml       # 4-job CI: ShellCheck, yamllint+kubeconform, Trivy IaC, Python/C++/CDS E2E
├── Makefile                       # Single-command deploy & verify targets (apply-m1..m5, verify-all)
├── docs/
│   ├── IMPLEMENTATION_PLAN.md     # Architecture, CDS control matrix, and SLOs
│   ├── DEMO_GUIDE.md              # 5-minute live demo playbook & visual inspection guide
│   ├── adr/                       # Architecture Decision Records (0001–0003)
│   ├── benchmarks/                # Recorded cold vs. warm offline build benchmark results
│   └── milestones/                # Milestone 1–5 specifications
├── infrastructure/
│   ├── namespaces/                # low-side, cds-gate, high-side namespaces, PSA, NetworkPolicies, PVCs
│   ├── low-side/                  # Rootless Gitea + Actions runner manifests
│   ├── high-side/                 # Offline Gitea, Zot OCI registry, package mirror, LLM NetworkPolicy/Service
│   ├── compliance/kyverno-policies/ # Kyverno v1.20 CEL NamespacedValidatingPolicy & ImageValidatingPolicy
│   └── observability/             # Grafana Build Factory Health & DevEx dashboard ConfigMap
├── cds-guard/                     # Cross-Domain validator, JSONL audit logger, Prometheus exporter, HDF/CKL generator
├── triage-agent/                  # Air-gapped Ollama RCA engine, HTTP webhook server, Prometheus metrics
├── workloads/autonomy-nav/        # Polyglot C++17 (CMake/Conan) + Python (MAVLink->CoT DIL HIL sim) workload
└── scripts/                       # Automated air-gap, CDS gate, offline rebuild, Kyverno, compliance & LLM proofs
```
