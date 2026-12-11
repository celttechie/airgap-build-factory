#!/usr/bin/env bash
# End-to-End Air-Gapped Agentic Build Triage Proof (Milestone 5 / Hardened M6)
# Runs an ephemeral Kyverno-compliant pod inside `high-side` labeled
# `airgap-build-factory.io/llm-client: "true"` to prove:
#   1. Zero external internet egress (https://pypi.org MUST fail)
#   2. Internal GPU Ollama endpoint (llm-inference:11434) IS reachable
#   3. All 3 injected failure modes produce accurate offline RCA comments in < 30s
#      using the real local Ollama model (enforced by default via REQUIRE_LLM=1)
set -euo pipefail

NAMESPACE="high-side"
POD_NAME="triage-agent-proof-$(date +%s)"
CM_NAME="triage-agent-src"
IMAGE="${HIGH_SIDE_PYTHON_IMAGE:-python:3.12-slim}"
OLLAMA_MODEL="${OLLAMA_MODEL:-llama3.1:8b}"
REQUIRE_LLM="${REQUIRE_LLM:-1}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cleanup() {
  kubectl delete pod -n "$NAMESPACE" "$POD_NAME" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl delete configmap -n "$NAMESPACE" "$CM_NAME" --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [1/4] Verifying llm-inference NetworkPolicy and Service in high-side ==="
kubectl -n "$NAMESPACE" get networkpolicy allow-high-side-llm-inference >/dev/null
kubectl -n "$NAMESPACE" get service llm-inference >/dev/null
echo "OK: allow-high-side-llm-inference NetworkPolicy and llm-inference Service present."

echo "=== [2/4] Staging triage-agent source into high-side ==="
kubectl -n "$NAMESPACE" create configmap "$CM_NAME" \
  --from-file="__init__.py=${REPO_ROOT}/triage-agent/triage_agent/__init__.py" \
  --from-file="models.py=${REPO_ROOT}/triage-agent/triage_agent/models.py" \
  --from-file="analyzer.py=${REPO_ROOT}/triage-agent/triage_agent/analyzer.py" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null

echo "=== [3/4] Running 3 injected failure modes against local GPU Ollama inside high-side ==="
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${POD_NAME}
  namespace: ${NAMESPACE}
  labels:
    app: triage-agent-proof
    airgap-build-factory.io/llm-client: "true"
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: triage-proof
      image: ${IMAGE}
      imagePullPolicy: IfNotPresent
      env:
        - name: PYTHONDONTWRITEBYTECODE
          value: "1"
        - name: OLLAMA_URL
          value: "http://llm-inference.high-side.svc.cluster.local:11434"
        - name: OLLAMA_MODEL
          value: "${OLLAMA_MODEL}"
        - name: REQUIRE_LLM
          value: "${REQUIRE_LLM}"
      command:
        - python3
        - -c
        - |
          import json, os, sys, urllib.request

          # 1. Confirm external WAN egress is STILL blocked
          try:
              urllib.request.urlopen("https://pypi.org", timeout=2)
              raise RuntimeError("AIR-GAP VIOLATION: external egress succeeded!")
          except Exception as exc:
              if "AIR-GAP VIOLATION" in str(exc):
                  raise
              print("PASS [air-gap]: External egress blocked from triage-agent pod.")

          # 2. Confirm internal Ollama endpoint is reachable & warm up model into GPU VRAM
          ollama_url = os.environ["OLLAMA_URL"]
          model = os.environ["OLLAMA_MODEL"]
          require_llm = os.environ.get("REQUIRE_LLM", "1") == "1"
          with urllib.request.urlopen(f"{ollama_url}/api/tags", timeout=5) as resp:
              assert resp.status == 200
          print(f"PASS [internal-llm]: {ollama_url} reachable (HTTP 200).")

          warmup_body = json.dumps({
              "model": model,
              "prompt": "Reply with JSON {\"ok\":true}",
              "format": "json",
              "stream": False,
              "options": {"num_predict": 12},
          }).encode("utf-8")
          warmup_req = urllib.request.Request(
              f"{ollama_url}/api/generate",
              data=warmup_body,
              headers={"Content-Type": "application/json"},
              method="POST",
          )
          try:
              with urllib.request.urlopen(warmup_req, timeout=60) as resp:
                  assert resp.status == 200
              print(f"OK [warmup]: Local model {model} warm in inference node.")
          except Exception as exc:
              if require_llm:
                  raise RuntimeError(f"Ollama warmup failed for {model}: {exc}") from exc
              print(f"WARN [warmup]: Ollama warmup skipped ({exc}); REQUIRE_LLM=0.")

          # 3. Run all 3 injected failure modes against local GPU Ollama
          sys.path.insert(0, "/workspace")
          from triage_agent.analyzer import analyze_failure
          from triage_agent.models import BuildFailureEvent

          cases = [
              ("dependency-drift", BuildFailureEvent(
                  repo="mission/autonomy-nav", commit_sha="a1b2c3d4e5f6", author="alice",
                  workflow="high-side-offline-ci", failing_step="pip install --no-index",
                  log_excerpt="ERROR: Could not find a version that satisfies the requirement scipy==1.14.1\nERROR: No matching distribution found for scipy==1.14.1",
              )),
              ("sim-test-regression", BuildFailureEvent(
                  repo="mission/autonomy-nav", commit_sha="b2c3d4e5f678", author="bob",
                  workflow="high-side-offline-ci", failing_step="pytest test_hil_sim.py",
                  log_excerpt="FAILED test_hil_sim.py::test_dil_outage_and_lossless_ordered_replay\nAssertionError: Expected 8 buffered CoT frames replayed on reconnect, got 0",
              )),
              ("compliance-gate", BuildFailureEvent(
                  repo="mission/autonomy-nav", commit_sha="c3d4e5f67890", author="carol",
                  workflow="high-side-deploy", failing_step="kubectl apply",
                  log_excerpt="admission webhook validate.kyverno.svc denied the request: DISA STIG violation: readOnlyRootFilesystem=true required",
              )),
          ]

          for expected, event in cases:
              rep = analyze_failure(event, ollama_url=ollama_url, model=model, timeout_s=28.0)
              assert rep.category == expected, f"Expected {expected}, got {rep.category}"
              assert rep.latency_ms < 30000, f"Exceeded 30s SLO: {rep.latency_ms}ms"
              assert f"@{event.author}" in rep.markdown_comment
              if require_llm:
                  assert rep.inference_backend.startswith("ollama:"), (
                      f"REQUIRE_LLM=1 but got fallback backend={rep.inference_backend}"
                  )
              print(f"PASS [triage:{expected}]: backend={rep.inference_backend} latency={rep.latency_ms}ms owner=@{rep.owner}")
      resources:
        requests:
          cpu: 50m
          memory: 64Mi
        limits:
          cpu: 500m
          memory: 256Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: src
          mountPath: /workspace/triage_agent
          readOnly: true
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: src
      configMap:
        name: ${CM_NAME}
    - name: tmp
      emptyDir: {}
EOF

echo "=== [4/4] Waiting for triage-agent proof pod completion ==="
for _ in $(seq 1 90); do
  PHASE="$(kubectl get pod -n "$NAMESPACE" "$POD_NAME" -o jsonpath='{.status.phase}')"
  if [[ "$PHASE" == "Succeeded" || "$PHASE" == "Failed" ]]; then
    break
  fi
  sleep 2
done

kubectl logs -n "$NAMESPACE" "$POD_NAME" 2>&1 || kubectl describe pod -n "$NAMESPACE" "$POD_NAME" | tail -n 30
PHASE="$(kubectl get pod -n "$NAMESPACE" "$POD_NAME" -o jsonpath='{.status.phase}')"
if [[ "$PHASE" != "Succeeded" ]]; then
  echo "❌ Air-gapped triage-agent proof failed (phase=${PHASE})." >&2
  exit 1
fi

echo "✅ AIR-GAPPED AGENTIC TRIAGE PROOF PASSED (3/3 failure modes diagnosed offline in < 30s)."
