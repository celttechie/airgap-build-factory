# Milestone 4: Build System Observability & Compliance-as-Code (Kyverno + OpenSCAP + MITRE SAF)

**Goal:** Instrument both enclaves with Prometheus/Grafana build-velocity dashboards and automate RMF / DISA STIG / NIST SP 800-53 & 800-171 enforcement and evidence generation using **Kyverno**, **OpenSCAP**, and **MITRE SAF** (see [ADR-0002](../adr/0002-kyverno-openscap-mitre-saf-compliance.md)).

## Deliverables / Issues
1. **Build Factory Prometheus Metrics Exporter**
   - Export build duration, runner queue wait time, cache hit ratio, CDS transfer pass/fail counts, and CVE rejection counts from `cds-guard` and Gitea runners.
2. **Grafana "Build Factory Health & DevEx" Dashboard-as-Code**
   - Provision version-controlled Grafana dashboard JSON covering Low-Side vs. High-Side build latency, failure rates, runner utilization, and CDS transfer audit telemetry.
3. **Kyverno Air-Gapped Admission Control & K8s STIG Policies**
   - Deploy **Kyverno** inside `high-side` (100% offline).
   - Enforce `ClusterPolicy` rules for:
     - **Offline Cosign image signature & SBOM attestation verification** against the trusted CDS public key (blocking unsigned/unverified images).
     - **Kubernetes DISA STIG hardening** (non-root execution, read-only root filesystem, privilege escalation denied, required resource limits, zero-egress namespace guardrails).
   - Emit standard `PolicyReport` (`wgpolicyk8s.io/v1alpha2`) CRDs and scrape policy pass/fail metrics into Prometheus.
4. **OpenSCAP + MITRE SAF Automated DISA STIG Evidence Pipeline**
   - Run **OpenSCAP** (`oscap` with `ComplianceAsCode/content` DISA STIG XCCDF profiles) against build-node / base-image baselines.
   - Normalize OpenSCAP XML and Trivy JSON outputs via **MITRE SAF** (`saf convert`) into **HDF JSON** and **DISA STIG Viewer `.ckl` checklists** mapped to NIST SP 800-53 / 800-171 for ISSO/ISSM accreditation packages.

## Acceptance Criteria
- Grafana renders live metrics from both enclaves.
- Kyverno rejects an unsigned or privileged test pod in `high-side` and passes signed, hardened workload pods.
- High-Side CI emits an ISSO-ready MITRE SAF HDF JSON + `.ckl` checklist artifact on every release build.
