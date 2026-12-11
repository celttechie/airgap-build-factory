# Live Demo & Showcase Guide (`airgap-build-factory`)

Use this 5-minute playbook to demonstrate the full two-enclave air-gapped build factory live (in an interview, architecture review, or screen share) or inspect its compliance and observability artifacts visually.

---

## Prerequisites

- `kubectl` configured for your `k3s` cluster (e.g., `export KUBECONFIG=~/.kube/airgap-sandbox.yaml`)
- All 5 milestone stacks applied (`make apply-m1 && make apply-m2 && make apply-m3 && make apply-m4 && make apply-m5`)
- Kyverno v1.20+ installed (`helm upgrade --install kyverno kyverno/kyverno -n kyverno --create-namespace`)

---

## 5-Minute Live Demo Playbook

### Beat 1 — Show Live Two-Enclave Topology & Hardened Policies (30s)

```bash
kubectl get pods,svc,pvc -n low-side
kubectl get pods,networkpolicy,nvpol,nivpol -n high-side
```

**Talking points:**
- `low-side` hosts connected Gitea + Actions runners; `high-side` hosts offline Gitea (`OFFLINE_MODE=true`), Zot OCI registry, and an internal `pip`/`Conan` package mirror.
- Every `high-side` pod runs non-root with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, dropped `ALL` capabilities, and explicit CPU/memory limits.

---

### Beat 2 — Prove Zero-Egress & Cross-Enclave Isolation (45s)

```bash
make verify-airgap
```

**What the audience sees:**
```text
PASS (Blocked as expected): Direct external IP TCP 443 (1.1.1.1)
PASS (Blocked as expected): Direct external IP TCP 80 (8.8.8.8)
PASS (Blocked as expected): External HTTPS fetch (https://pypi.org)
PASS (Blocked as expected): External HTTP fetch (http://example.com)
PASS (Blocked as expected): Cross-enclave egress to low-side Gitea
PASS (Blocked as expected): Unauthorized LLM egress from non-llm-client pod
PASS (Allowed as expected): Intra-namespace high-side service DNS + HTTP succeeded.
```

---

### Beat 3 — Sign, Verify, and Tamper a CDS Transfer Bundle Live (45s)

```bash
./scripts/verify-cds-gate.sh
```

**What the audience sees:**
- Exports a git bundle + `autonomy-nav` polyglot manifests + CycloneDX SBOM + Trivy report + SHA-256 manifest + asymmetric signature.
- `cds-guard` passes and promotes the clean bundle in `< 10 ms`.
- Appending `"tampered"` to `repo.bundle` causes deterministic rejection (`SHA256_MISMATCH`), proves the promoted artifact is untouched, validates both JSONL audit records, and exports Prometheus counters (`PASS 1`, `REJECT 1`).

---

### Beat 4 — Trigger 5 Kyverno v1.20 CEL Rejections & Generate ISSO Evidence (90s)

```bash
make verify-m4
```

**What the audience sees:**
- Kyverno's CEL admission webhook rejects 5 concrete bypass attempts with exact policy messages:
  1. Privileged / root pod (`high-side-stig-hardening`)
  2. Unhardened `initContainer` smuggling (`high-side-stig-hardening`)
  3. Mutable `:latest` image tag (`high-side-stig-hardening`)
  4. Untagged port-numbered registry image `registry.internal.local:5000/untagged-app` (`high-side-stig-hardening`)
  5. Unsigned internal Zot registry image (`high-side-verify-cosign-images`)
- Admits a hardened, pinned-tag workload pod, verifies live `PolicyReport` CRDs (`pass=18, fail=0`), and emits validated MITRE SAF HDF JSON + DISA STIG `.ckl` XML into `/tmp/compliance-evidence/`.

---

### Beat 5 — Air-Gapped Local-GPU LLM Build Triage in `< 2s` (60s)

```bash
make verify-m5
```

**What the audience sees:**
- Inside a `high-side` pod labeled `airgap-build-factory.io/llm-client: "true"`:
  - `https://pypi.org` is still **blocked** (zero internet egress).
  - Local GPU `ollama:llama3.1:8b` is reached over the narrow TCP `11434` `NetworkPolicy` allowlist.
  - All 3 injected CI failure modes (`dependency-drift`, `sim-test-regression`, `compliance-gate`) are diagnosed in **`~1.7s–2.0s`** (vs. `< 30s` SLO) with `@owner` routing.

#### Sample Rendered RCA Comment (`triage-agent`)

```markdown
### Air-Gapped Build Triage RCA (`sim-test-regression`)

- **Owner:** @bob
- **Repo / Commit:** `mission/autonomy-nav` @ `b2c3d4e5f678`
- **Failing Step:** `pytest test_hil_sim.py`
- **Inference Backend:** `ollama:llama3.1:8b` (`1947ms`)

#### Root Cause
The offline HIL/SITL DIL radio outage test failed because 0 buffered Cursor on Target (CoT) frames were replayed on link recovery instead of the expected 8 frames.

#### Key Failing Lines
FAILED test_hil_sim.py::test_dil_outage_and_lossless_ordered_replay
AssertionError: Expected 8 buffered CoT frames replayed on reconnect, got 0

#### Suggested Remediation
Inspect `DILRadioLink.set_connected()` in `workloads/autonomy-nav/python/autonomy_nav/hil_sim.py` to ensure queued FIFO frames are flushed upon reconnect, then re-run `make test-m2`.
```

---

## One-Command Full Proof

Run all 5 milestones sequentially:

```bash
make verify-all
```

---

## Visual Inspection Options (For Panels & ISSOs)

1. **MITRE Heimdall Lite (Interactive Compliance Dashboard):**
   - Generate evidence with `make evidence-m4`.
   - Open `https://heimdall-lite.mitre.org` (client-side only) and upload `/tmp/compliance-evidence/compliance-hdf.json` to inspect NIST SP 800-53 control mappings (`RA-5`, `CM-6`, `AC-6`, `AU-2`, `SI-7`).
2. **DISA STIG Viewer:**
   - Open `/tmp/compliance-evidence/disa-stig.ckl` to inspect authentic `<CHECKLIST>` `NotAFinding` / `Open` findings and CCI references.
3. **Grafana Dashboard (`Build Factory Health & DevEx`):**
   - Import the JSON inside `infrastructure/observability/grafana-dashboard-cm.yaml` into any Grafana instance scraping `cds-guard metrics --serve --port 9108`, `triage-agent serve --port 8090` (`/metrics`), and Kyverno's `kyverno_policy_results_total`.
