# Milestone 1: Two-Enclave K3s Foundation & Zero-Egress Boundary Enforcement

**Goal:** Stand up the `low-side`, `cds-gate`, and `high-side` namespaces on a bare-metal `k3s` cluster with verified zero-egress isolation for the `high-side` enclave.

## Deliverables / Issues
1. **Provision namespaces & dedicated NVMe/SSD storage class bindings**
   - Create declarative manifests under `infrastructure/namespaces/` for `low-side`, `cds-gate`, and `high-side`.
   - Bind PVCs explicitly to a dedicated non-root data StorageClass so build/registry churn never impacts the OS root filesystem.
2. **Enforce strict zero-egress `NetworkPolicy` on `high-side`**
   - Default-deny all egress and ingress in `high-side`.
   - Allowlist only intra-namespace traffic (High-Side Gitea, Zot registry, offline package mirror, internal CoreDNS for `.high-side.svc.cluster.local`).
   - Verify the cluster CNI enforces egress policies.
3. **Automated Air-Gap Proof Test (`scripts/verify-airgap.sh`)**
   - Launch ephemeral test pod in `high-side` and assert `curl https://1.1.1.1`, `curl https://pypi.org`, and external DNS lookups all fail (timeout/blocked).
   - Assert internal service DNS inside `high-side` succeeds.

## Acceptance Criteria
- `make verify-airgap` passes with 100% deterministic proof that `high-side` pods have zero WAN egress.
