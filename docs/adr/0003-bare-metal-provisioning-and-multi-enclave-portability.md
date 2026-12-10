# ADR-0003: Bare-Metal Host Provisioning, Storage Isolation & Multi-Enclave Portability

- **Status:** Accepted
- **Date:** 2026-12-10

## Context
Defense build factories run on physical, on-premises hardware across multiple security enclaves. While this reference implementation runs on a single bare-metal Linux `k3s` host for rapid iteration and reviewer reproducibility, its architecture must reflect production bare-metal engineering discipline (OS hardening, storage isolation, deterministic provisioning) and scale cleanly to multi-node or physically air-gapped datacenter deployments without rewriting CI pipelines or `cds-guard`.

## Decision
1. **Declarative Bare-Metal Host Lifecycle:**
   - Treat the underlying Linux host as an immutable, reproducible asset provisioned via PXE/Ansible and continuously audited against DISA STIG baselines via **OpenSCAP** (`ComplianceAsCode/content`).
   - Keep host-specific details (IP addresses, PCIe/NVMe device paths, node names) outside repository manifests using parameterized storage classes and Kubernetes service DNS.
2. **Strict OS-Root vs. Build-Data Storage Isolation:**
   - Bind all registry (`Zot`), package mirror (`pip`/`Conan`), Git forge, and ephemeral runner PVCs to a dedicated high-IOPS NVMe/SSD data volume/StorageClass—never the host OS root partition—preventing build artifact churn from destabilizing the control plane.
3. **1:1 Portability from Single-Node Lab to Physically Air-Gapped Multi-Enclave Datacenter:**

| Architectural Component | Single-Node `k3s` Reference Mode | Physically Air-Gapped Multi-Enclave Mode |
| :--- | :--- | :--- |
| **Enclave Boundary** | `low-side` and `high-side` namespaces + default-deny egress `NetworkPolicy` | Separate physical VLANs / switches / bare-metal Kubernetes clusters |
| **Cross-Domain Boundary** | `cds-guard` staging PVC + automated policy/signature verification | Accredited hardware CDS / one-way data diode (Owl/Forcepoint) + `cds-guard` software pre/post-transfer hooks |
| **Service Discovery** | Cluster-internal DNS (`*.high-side.svc.cluster.local`) | Enclave-local DNS + internal load balancers (MetalLB / hardware F5) |
| **CI Workflows & Workloads** | Identical declarative Gitea Actions YAML | **Zero changes required** — same manifests and workflows |

## Consequences
- **Positive:** Reviewers can reproduce the complete architecture on a single Linux host or VM while seeing a direct, credible migration path to multi-rack classified build clusters.
- **Trade-off:** Physical-layer controls (switch ACLs, out-of-band IPMI/LOM VLAN isolation, optical diodes) are documented as architectural boundaries rather than emulated in software.
