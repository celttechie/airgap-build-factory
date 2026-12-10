# ADR-0002: Layered Compliance-as-Code with Kyverno, OpenSCAP, and MITRE SAF

- **Status:** Accepted
- **Date:** 2026-12-10

## Context
Air-gapped defense build factories must enforce container/cluster hardening, verify cryptographic artifact provenance, and produce continuous compliance artifacts (RMF, DISA STIGs, NIST SP 800-53/800-171) that ISSMs and ISSOs can ingest into eMASS.

Earlier DoD prototypes often used Defense Unicorns **Lula v1** (`defenseunicorns-labs/lula1`) for Go-based OSCAL runtime validation. However, Lula v1 has moved to maintenance mode, while **Lula v2** (`defenseunicorns/lula`) pivoted into a TypeScript GitOps compliance-management web UI rather than a runtime enforcement engine. Relying on a deprecated v1 CLI would introduce unnecessary tool lock-in and diverge from active CNCF and DoD software factory standards.

## Decision
Adopt a three-layer, vendor-neutral compliance-as-code architecture in the `high-side` enclave:

1. **Kubernetes Admission & Supply-Chain Gate — Kyverno:**
   - Enforces **offline Cosign signature verification** and CycloneDX SBOM attestation checks against the trusted CDS public key at admission time.
   - Enforces Kubernetes DISA STIG hardening baselines (non-root containers, read-only root filesystems, privilege escalation denied) and publishes standard `PolicyReport` CRDs scraped by Prometheus.
2. **Host & Base-Image DISA STIG Scanning — OpenSCAP (`ComplianceAsCode/content`):**
   - Evaluates build-node and base-image configurations directly against official DISA STIG XCCDF/OVAL profiles completely offline.
3. **RMF / ISSO Evidence Normalization — MITRE SAF (`saf` CLI):**
   - Normalizes OpenSCAP XML and Trivy JSON results into **Heimdall Data Format (HDF)** JSON and **DISA STIG Viewer `.ckl`** checklists mapped to NIST SP 800-53 / 800-171 controls for eMASS accreditation workflows.

## Consequences
- **Positive:** 100% actively maintained CNCF/DoD-standard tooling; works completely offline; produces real `.ckl`/HDF artifacts understood by ISSMs/ISSOs across defense tech companies and DoD primes; enforces cryptographic supply-chain trust at admission time rather than only at audit time.
- **Trade-off:** Manages three focused tools instead of a single monolithic CLI, though each tool owns a clean, orthogonal responsibility (admission control vs. OS STIG scanning vs. evidence normalization).
