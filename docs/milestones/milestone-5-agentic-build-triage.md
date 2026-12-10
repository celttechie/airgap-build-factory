# Milestone 5: Air-Gapped Agentic Build-Failure Triage & Developer Routing

**Goal:** Deploy a 100% offline, local-LLM agentic triage service on an internal GPU/inference node that automatically diagnoses failed CI builds and routes concise, actionable root-cause feedback to the responsible engineer.

## Deliverables / Issues
1. **Local Inference Endpoint (`Ollama` / `vLLM` on Local GPU/Compute Host)**
   - Expose local inference endpoint to `high-side` via a narrow, explicit `NetworkPolicy` allowlist (zero external internet access).
2. **`triage-agent` FastAPI Webhook & RCA Engine**
   - Receive Gitea Actions failure webhooks in `high-side`.
   - Collect failing step logs, `git diff`, commit author (`CODEOWNERS`/git metadata), and recent build metrics.
   - Prompt local LLM to classify root cause (`dependency-drift`, `compiler-error`, `sim-test-regression`, `compliance-gate`, `infra-flake`), extract exact failing lines, suggest remediation, and post a structured PR/commit comment tagging the responsible engineer.
3. **End-to-End Failure Injection Verification**
   - Test 3 injected failure modes (missing offline pip/Conan dependency, broken simulation assertion, Kyverno/Trivy compliance gate failure) and verify accurate offline RCA comments within < 30 seconds.

## Acceptance Criteria
- All 3 injected failure modes produce grounded, actionable RCA comments in High-Side Gitea with zero outbound internet calls.
