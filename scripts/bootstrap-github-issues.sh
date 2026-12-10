#!/usr/bin/env bash
# Bootstrap GitHub milestones and issues for celttechie/airgap-build-factory
# Run after creating the GitHub repo: gh repo create celttechie/airgap-build-factory --public --source=.
set -euo pipefail

REPO="${1:-celttechie/airgap-build-factory}"
echo "Bootstrapping milestones and issues for $REPO..."

create_milestone() {
  local title="$1"
  local desc="$2"
  gh api "repos/$REPO/milestones" -f title="$title" -f description="$desc" --jq '.number'
}

M1="Milestone 1: Two-Enclave K3s Foundation"
M2="Milestone 2: Low-Side CI & Signed CDS Gate"
M3="Milestone 3: High-Side Offline Rebuild & HIL CI"
M4="Milestone 4: Observability & Compliance-as-Code (Kyverno + OpenSCAP + MITRE SAF)"
M5="Milestone 5: Air-Gapped Agentic Build Triage"

create_milestone "$M1" "Namespace-isolated low-side/cds-gate/high-side on bare-metal k3s with verified zero-egress NetworkPolicies." >/dev/null
create_milestone "$M2" "Low-side Gitea CI, polyglot pip/Conan dependency bundling, SBOM/Cosign/Trivy, and cds-guard validator." >/dev/null
create_milestone "$M3" "High-side offline Gitea, Zot registry, pip/Conan mirrors, ephemeral K8s runners, and HIL simulation CI." >/dev/null
create_milestone "$M4" "Prometheus/Grafana build velocity dashboards, Kyverno Cosign/K8s-STIG admission gates, and OpenSCAP + MITRE SAF (.ckl/HDF) evidence automation." >/dev/null
create_milestone "$M5" "Offline local-LLM agentic build-failure RCA and developer routing service." >/dev/null

gh issue create -R "$REPO" -m "$M1" -t "infra: provision low-side, cds-gate, and high-side namespaces with dedicated NVMe/SSD storage bindings" -b "Create declarative namespace manifests and PVC storage bindings targeting a dedicated non-root data StorageClass on k3s."
gh issue create -R "$REPO" -m "$M1" -t "security: enforce default-deny zero-egress NetworkPolicy on high-side enclave" -b "Configure and verify strict zero-egress NetworkPolicy blocking all external DNS/WAN traffic from high-side runner pods."
gh issue create -R "$REPO" -m "$M1" -t "test: implement automated verify-airgap.sh negative egress proof suite" -b "Automate verification that external HTTP/DNS fails from high-side while internal service discovery succeeds."

gh issue create -R "$REPO" -m "$M2" -t "ci: deploy low-side Gitea forge and ephemeral Kubernetes Actions runners" -b "Stand up Gitea and K8s runner pods in low-side namespace with NVMe build caches."
gh issue create -R "$REPO" -m "$M2" -t "supply-chain: build polyglot Python (pip) + C++ (Conan) low-side SBOM, Trivy, and Cosign CDS bundle pipeline" -b "Create sample workload and CI workflow exporting git bundle, pip wheelhouse, Conan cache, OCI tarballs, Syft SBOM, Trivy report, and Cosign signatures."
gh issue create -R "$REPO" -m "$M2" -t "feat(cds-guard): implement Python Cross-Domain transfer validator with policy gate and JSONL audit log" -b "Implement cds-guard to verify Cosign signatures, SHA-256 manifests, zero-CRITICAL CVE policy, and immutable audit logging, with negative tamper tests."

gh issue create -R "$REPO" -m "$M3" -t "infra: deploy high-side offline Gitea, Zot OCI registry, and pip/Conan package mirrors" -b "Deploy offline artifact services inside high-side and wire cds-guard ingest stage."
gh issue create -R "$REPO" -m "$M3" -t "ci: run 100% offline ephemeral K8s rebuild and automated HIL/simulation test pipeline in high-side" -b "Mirror CI workflow to high-side and execute full offline source rebuild + MAVLink/autonomy simulation validation."
gh issue create -R "$REPO" -m "$M3" -t "perf: benchmark cold vs. warm ephemeral runner build times and cache hit rates" -b "Measure and document build velocity improvements from offline dependency and layer caching."

gh issue create -R "$REPO" -m "$M4" -t "obs: expose Prometheus metrics for build latency, runner queues, and CDS transfer gates" -b "Instrument cds-guard and build runners to export DevEx and transfer telemetry."
gh issue create -R "$REPO" -m "$M4" -t "obs: create Grafana Build Factory Health & DevEx dashboard as code" -b "Provision version-controlled Grafana JSON dashboard comparing low-side and high-side build performance."
gh issue create -R "$REPO" -m "$M4" -t "compliance: deploy Kyverno in high-side for offline Cosign signature verification and K8s DISA STIG admission control" -b "Deploy Kyverno offline with ClusterPolicies enforcing Cosign image signatures, SBOM attestations, and K8s STIG hardening (non-root, read-only rootfs), exporting PolicyReport metrics."
gh issue create -R "$REPO" -m "$M4" -t "compliance: integrate OpenSCAP + MITRE SAF to emit ISSO-ready HDF JSON and DISA .ckl checklists" -b "Run OpenSCAP DISA STIG XCCDF profiles and convert OpenSCAP/Trivy outputs via MITRE SAF CLI into HDF JSON and .ckl artifacts mapped to NIST SP 800-53/800-171."

gh issue create -R "$REPO" -m "$M5" -t "ai: configure local Ollama/vLLM inference service with air-gap NetworkPolicy" -b "Expose local GPU/compute inference to high-side via explicit internal NetworkPolicy rule with zero internet egress."
gh issue create -R "$REPO" -m "$M5" -t "feat(triage-agent): build FastAPI webhook for offline LLM build-failure RCA and engineer routing" -b "Ingest failed Gitea Actions logs + git diff + author metadata, classify root cause, and post actionable RCA comments."
gh issue create -R "$REPO" -m "$M5" -t "test: validate agentic triage against 3 injected failure modes (dependency drift, sim failure, compliance gate)" -b "Verify accurate offline RCA and routing within < 30s across all 3 failure scenarios."

echo "Done! All 5 milestones and 16 issues created in $REPO."
