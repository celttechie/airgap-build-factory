# Air-Gapped Build Factory (`airgap-build-factory`)

A two-enclave, defense-grade **Air-Gapped CI/CD & Cross-Domain Build Factory** reference platform running on Kubernetes (`k3s`), demonstrating how unclassified software engineering workflows are securely mirrored, cryptographically verified, transferred across a simulated Cross-Domain Solution (CDS) boundary, rebuilt completely offline, validated via automated simulation/HIL pipelines, observed with Prometheus/Grafana, enforced with Kyverno + OpenSCAP + MITRE SAF, and triaged by a 100% offline local LLM agent.

---

## Defense & Autonomous Systems Capabilities

| Engineering Domain | Reference Implementation in This Repository |
| :--- | :--- |
| **Air-Gapped CI/CD Mirroring** | Declarative two-enclave architecture (`low-side` -> `high-side`) with mirrored Git forges and ephemeral Kubernetes build runners |
| **Controlled Cross-Domain Transfer (CDS)** | `cds-guard` transfer validator modeling software-layer CDS controls: Cosign verification, SHA-256 manifests, Syft CycloneDX SBOMs, Trivy CVE gates, and immutable JSONL audit logs |
| **Polyglot Offline Dependency Mirrors** | Self-contained `pip` wheelhouse, `Conan` (C++) offline cache, and `Zot` offline OCI registry for zero-egress rebuilds |
| **Automated HIL / Simulation Validation** | Offline CI execution of synthetic MAVLink/ROS2 -> CoT DIL outage/recovery simulation (`tactical-edge-gateway`) + C++ (`Conan`/`CMake`) validation |
| **RMF / DISA STIG / Supply-Chain Compliance** | **Kyverno** (offline Cosign admission control + K8s STIG hardening) + **OpenSCAP & MITRE SAF** (DISA STIG XCCDF -> ISSO-ready HDF JSON & `.ckl` checklists mapped to NIST SP 800-53 / 800-171) |
| **Build Velocity & DevEx Observability** | Prometheus metrics + Grafana dashboard-as-code tracking cold vs. warm build latency, cache hit rates, runner queue wait times, and CDS transfer gates |
| **Offline Agentic Build-Failure Triage** | Local-LLM webhook service (`triage-agent`) diagnosing failed high-side CI logs + `git diff` and routing RCA comments to the responsible engineer with zero internet egress |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph LowSide["Low-Side Enclave (Unclassified / Connected)"]
        GiteaLow["Gitea (Low-Side Git)"]
        RunnerLow["Ephemeral K8s Runners"]
        Supply["SBOM (Syft) + Trivy + Cosign"]
        Bundle["Zarf / OCI CDS Bundle Export"]
        GiteaLow --> RunnerLow --> Supply --> Bundle
    end

    subgraph CDS["Simulated Cross-Domain Solution (CDS Gate)"]
        Guard["cds-guard (Python Validator)\n1. Cosign Signature Verify\n2. SHA-256 Manifest Check\n3. CVE Policy Gate\n4. Immutable Audit Log"]
    end

    subgraph HighSide["High-Side Enclave (Zero-Egress NetworkPolicy)"]
        GiteaHigh["Gitea (Mirrored Git)"]
        RegHigh["Zot Offline OCI Registry"]
        PkgHigh["Offline Package Mirror\n(pip wheelhouse + Conan C++ cache)"]
        RunnerHigh["Ephemeral K8s Build & HIL Runners"]
        Kyverno["Kyverno Admission Gate\n(Cosign Verify + K8s STIGs)"]
        SAF["OpenSCAP + MITRE SAF\n(DISA STIG XCCDF -> HDF/.ckl)"]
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

## Reference Bare-Metal Requirements & Host Lifecycle

Designed to run on any single-node or multi-node bare-metal Linux host (or isolated VM cluster) running `k3s` with a NetworkPolicy-enforcing CNI:

- **Compute & Memory:** Multi-core x86_64 Linux host (recommended `>= 8 vCPU`, `>= 32 GiB RAM` for concurrent low-side/high-side runners, registries, and observability).
- **Storage Topology & Isolation:** Strictly separate the OS root volume from a dedicated high-IOPS NVMe/SSD data volume (e.g., `/mnt/nvme_data` or dedicated local-path StorageClass) for OCI registries, `pip`/`Conan` mirrors, and ephemeral runner caches so build churn never exhausts root disk space.
- **Network Segmentation:** Enclave isolation enforced via Kubernetes default-deny `NetworkPolicy` (and compatible with physical VLAN/firewall segmentation in multi-host datacenter deployments).
- **Host Provisioning & Lifecycle:** Compatible with PXE/Ansible declarative host provisioning, immutable base OS hardening baselines verified with **OpenSCAP** (DISA STIG XCCDF), and reproducible teardown/rebuilds.
- **Optional Local GPU (Milestone 5):** Any local CUDA-capable GPU (`>= 12 GiB VRAM`) running `Ollama` or `vLLM` powers the 100% offline agentic build-failure triage service (CPU fallback supported for lightweight models).

---

## Reviewer Quick-Eval (15 Minutes)

Once deployed on a target `k3s` cluster, a reviewer can validate the entire platform end-to-end via `make verify-all` (or step-by-step):

1. **Prove Air-Gap Isolation (`make verify-airgap`):** Confirms `high-side` runner pods fail all external DNS/HTTP egress while resolving internal registries and mirrors.
2. **Test Cross-Domain Guard (`make verify-cds`):** Runs `cds-guard` against both a signed clean bundle (passes + writes audit log) and tampered/high-CVE fixtures (rejected deterministically).
3. **Run Offline High-Side Rebuild & HIL CI:** Triggers a High-Side Gitea workflow rebuilding Python + C++ (`Conan`) + container artifacts and executing the synthetic MAVLink/ROS2 HIL suite with zero internet access.
4. **Inspect Compliance & Observability:** Reviews Kyverno `PolicyReport` (Cosign + K8s STIG), MITRE SAF `.ckl`/HDF evidence artifacts, and the Grafana Build Factory DevEx dashboard.
5. **Trigger Offline Agentic RCA:** Pushes an intentional build failure and observes the local-LLM triage comment posted back to the PR/commit in `< 30s`.

---

## Engineering Roadmap & Milestones

See [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) for the complete phased engineering plan, real-world CDS comparison, and DevEx target SLOs.

| Milestone | Scope | Spec |
| :--- | :--- | :--- |
| **Milestone 1** | Two-Enclave K3s Foundation & Zero-Egress Boundary Enforcement | [milestone-1](docs/milestones/milestone-1-two-enclave-foundation.md) |
| **Milestone 2** | Low-Side CI/CD, Offline Dependency Caching (`pip` + `Conan`) & Signed CDS Bundles | [milestone-2](docs/milestones/milestone-2-low-side-ci-and-cds-gate.md) |
| **Milestone 3** | High-Side Offline Rebuild Factory, Ephemeral K8s Runners & HIL Simulation Validation | [milestone-3](docs/milestones/milestone-3-high-side-offline-rebuild-and-hil.md) |
| **Milestone 4** | Build System Observability (Prometheus/Grafana) & Compliance-as-Code (Kyverno + OpenSCAP + MITRE SAF) | [milestone-4](docs/milestones/milestone-4-observability-and-compliance.md) |
| **Milestone 5** | Air-Gapped Agentic Build-Failure Triage & Developer Routing (Local LLM) | [milestone-5](docs/milestones/milestone-5-agentic-build-triage.md) |

---

## Directory Layout (Planned)

```text
airgap-build-factory/
├── docs/
│   ├── IMPLEMENTATION_PLAN.md
│   ├── adr/
│   └── milestones/
├── infrastructure/
│   ├── namespaces/          # low-side, cds-gate, high-side + zero-egress NetworkPolicies
│   ├── gitea/               # Dual-enclave Git forges & ephemeral K8s runners
│   ├── registries/          # Offline Zot OCI registry & pip/Conan package mirrors
│   └── observability/       # Prometheus ServiceMonitors & Grafana build-factory dashboards
├── cds-guard/               # Python Cross-Domain transfer validator, policy engine & audit logger
├── triage-agent/            # Offline LLM build-failure RCA & owner-routing webhook service
├── workloads/               # Sample Python + C++ (Conan) autonomy/HIL test payloads
├── compliance/              # Kyverno K8s STIG/Cosign policies, OpenSCAP profiles & MITRE SAF HDF/.ckl configs
└── scripts/                 # Bootstrap, air-gap proof tests, and GitHub issue automation
```
