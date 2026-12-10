# ADR-0001: Two-Enclave Air-Gapped Simulation on Bare-Metal Kubernetes (`k3s`)

- **Status:** Accepted
- **Date:** 2026-12-09

## Context
Simulating classified/air-gapped CI/CD workflows typically requires multiple physical networks or heavy nested VM topologies that slow down iteration. We need a deterministic, auditable, hardware-agnostic reference architecture on a bare-metal Linux `k3s` host (with dedicated non-root NVMe/SSD storage and optional local GPU) that faithfully enforces zero-egress isolation while supporting real Kubernetes ephemeral build runners, offline artifact registries, and local LLM inference.

## Decision
Model the unclassified and classified networks as strictly isolated Kubernetes namespaces (`low-side`, `cds-gate`, `high-side`) on `k3s`:
1. `high-side` enforces a **default-deny egress NetworkPolicy** blocking all external DNS and WAN traffic; only explicitly whitelisted intra-namespace services (High-Side Gitea, Zot OCI registry, offline `pip`/`Conan` mirror, and the local air-gapped inference endpoint) are reachable.
2. Artifacts cross from `low-side` to `high-side` **exclusively** through `cds-guard`, which validates `cosign` signatures, SHA-256 manifests, SBOM presence, and CVE thresholds before pushing into High-Side storage and writing an immutable audit log.
3. All persistent volumes bind to a dedicated high-IOPS data StorageClass (separate from the host OS root filesystem) so registry growth and ephemeral build caches cannot impact host stability.

## Consequences
- **Positive:** Portable across any Linux bare-metal or VM `k3s` cluster; fast declarative teardown/rebuilds; true zero-egress enforcement verifiable via automated negative network tests; mirrors real-world defense CDS transfer semantics.
- **Trade-off:** Namespace-level NetworkPolicies rely on the CNI (Cilium, Calico, or `k3s` kube-router) enforcing egress rules; we verify CNI enforcement explicitly in Milestone 1 before deploying workloads.
