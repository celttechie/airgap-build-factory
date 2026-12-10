# Milestone 2: Low-Side CI/CD, Polyglot Dependency Caching & Signed CDS Gate

**Goal:** Build the unclassified ("low-side") CI/CD pipeline that produces signed, SBOM-attested, self-contained bundles (`pip` + `Conan` + OCI images + git bundle), and implement `cds-guard` to validate and transfer them across the boundary.

## Deliverables / Issues
1. **Deploy Low-Side Gitea + Ephemeral Kubernetes Actions Runners**
   - Deploy Gitea in `low-side` with K8s runner pods and NVMe cache volumes.
2. **Low-Side Supply-Chain Pipeline (SBOM + Trivy + Cosign + Dependency Mirror)**
   - Create sample hybrid Python (`pip`) + C++ (`Conan`/`CMake`) autonomy test workload in `workloads/`.
   - Low-side CI exports: git bundle, `pip` wheelhouse, `Conan` offline cache, OCI container tarballs, CycloneDX SBOM (`syft`), Trivy scan report, SHA-256 manifest, and `cosign` signatures.
3. **Implement `cds-guard` Cross-Domain Transfer Validator**
   - Python CLI/service under `cds-guard/` that verifies `cosign` signature + SHA-256 checksums, enforces zero-CRITICAL CVE policy gate, writes an immutable JSONL audit log, and rejects tampered or non-compliant bundles.
   - Unit + negative security tests (tampered tarball, missing SBOM, Critical CVE rejection).

## Acceptance Criteria
- Clean bundle passes `cds-guard` and is staged for `high-side`; tampered or policy-violating bundle is rejected with non-zero exit code and audit log entry.
