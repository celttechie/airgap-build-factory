#!/usr/bin/env bash
# Kyverno Admission Control & DISA STIG Proof Suite (Milestone 4 / Hardened M6)
# Proves Kyverno rejects privileged/root, initContainer bypass, :latest, untagged
# port-registry images, and unsigned Zot pods in `high-side` with exact policy
# denial messages, admits hardened pods, and reports PolicyReport pass > 0, fail == 0.
set -euo pipefail

NAMESPACE="high-side"
GOOD_POD="kyverno-stig-pass-probe"

cleanup() {
  kubectl delete pod -n "$NAMESPACE" "$GOOD_POD" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

assert_rejected_by_kyverno() {
  local desc="$1"
  local expected_pattern="$2"
  local pod_name="$3"
  local manifest="$4"
  local err_out

  if err_out="$(printf '%s\n' "$manifest" | kubectl apply -f - 2>&1)"; then
    kubectl delete pod -n "$NAMESPACE" "$pod_name" --ignore-not-found >/dev/null 2>&1 || true
    echo "FAIL: ${desc} was ADMITTED (expected Kyverno denial)!" >&2
    exit 1
  fi

  if ! printf '%s' "$err_out" | grep -qE "$expected_pattern"; then
    echo "FAIL: ${desc} failed for an UNEXPECTED reason (not matching /${expected_pattern}/):" >&2
    echo "$err_out" >&2
    exit 1
  fi
  echo "PASS (Rejected by Kyverno): ${desc}"
}

echo "=== [1/7] Verifying Kyverno CEL Policies are Active in high-side ==="
kubectl -n "$NAMESPACE" get namespacedvalidatingpolicy high-side-stig-hardening >/dev/null
kubectl -n "$NAMESPACE" get namespacedimagevalidatingpolicy high-side-verify-cosign-images >/dev/null
echo "OK: Kyverno NamespacedValidatingPolicy and NamespacedImageValidatingPolicy present."

echo "=== [2/7] Negative Test: Privileged / Root Pod MUST BE REJECTED ==="
assert_rejected_by_kyverno \
  "Privileged/root pod" \
  "high-side-stig-hardening|DISA STIG violation" \
  "kyverno-stig-fail-root" \
  "$(cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: kyverno-stig-fail-root
  namespace: ${NAMESPACE}
spec:
  restartPolicy: Never
  containers:
    - name: bad
      image: busybox:1.36
      command: ["sleep", "5"]
      securityContext:
        runAsUser: 0
        allowPrivilegeEscalation: true
EOF
)"

echo "=== [3/7] Negative Test: Unhardened initContainer Bypass MUST BE REJECTED ==="
assert_rejected_by_kyverno \
  "Unhardened initContainer bypass" \
  "high-side-stig-hardening|DISA STIG violation" \
  "kyverno-stig-fail-init" \
  "$(cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: kyverno-stig-fail-init
  namespace: ${NAMESPACE}
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  initContainers:
    - name: sneaky-init
      image: busybox:1.36
      command: ["true"]
      securityContext:
        allowPrivilegeEscalation: true
  containers:
    - name: main
      image: busybox:1.36
      command: ["sleep", "5"]
      resources:
        limits:
          cpu: 50m
          memory: 32Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
)"

echo "=== [4/7] Negative Test: Mutable :latest & Untagged Port-Registry Image MUST BE REJECTED ==="
assert_rejected_by_kyverno \
  "Mutable :latest image tag" \
  "high-side-stig-hardening|Supply-chain violation" \
  "kyverno-stig-fail-latest" \
  "$(cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: kyverno-stig-fail-latest
  namespace: ${NAMESPACE}
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: bad-tag
      image: busybox:latest
      command: ["sleep", "5"]
      resources:
        limits:
          cpu: 50m
          memory: 32Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
)"

assert_rejected_by_kyverno \
  "Untagged port-numbered registry image (implicit :latest)" \
  "high-side-stig-hardening|Supply-chain violation" \
  "kyverno-stig-fail-untagged-port" \
  "$(cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: kyverno-stig-fail-untagged-port
  namespace: ${NAMESPACE}
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: bad-port-ref
      image: registry.internal.local:5000/untagged-app
      command: ["sleep", "5"]
      resources:
        limits:
          cpu: 50m
          memory: 32Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
)"

echo "=== [5/7] Negative Test: Unsigned Internal Zot Registry Image MUST BE REJECTED ==="
assert_rejected_by_kyverno \
  "Unsigned Zot registry image" \
  "high-side-verify-cosign-images|Supply-chain violation|verifyImageSignatures" \
  "kyverno-cosign-fail-unsigned" \
  "$(cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: kyverno-cosign-fail-unsigned
  namespace: ${NAMESPACE}
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: unsigned
      image: zot-registry.high-side.svc.cluster.local:5000/unsigned-app:v1.0.0
      command: ["sleep", "5"]
      resources:
        limits:
          cpu: 50m
          memory: 32Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
)"

echo "=== [6/7] Positive Test: Hardened, Pinned-Tag Pod MUST BE ADMITTED ==="
kubectl delete pod -n "$NAMESPACE" "$GOOD_POD" --ignore-not-found --grace-period=0 --force >/dev/null 2>&1 || true
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${GOOD_POD}
  namespace: ${NAMESPACE}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: hardened
      image: busybox:1.36
      command: ["sh", "-c", "echo hardened-ok"]
      resources:
        requests:
          cpu: 25m
          memory: 32Mi
        limits:
          cpu: 100m
          memory: 64Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
EOF
kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/"$GOOD_POD" -n "$NAMESPACE" --timeout=60s >/dev/null
echo "PASS (Admitted as expected): Hardened, pinned-tag pod passed Kyverno and succeeded."

echo "=== [7/7] Verifying live Kyverno PolicyReport counts in high-side ==="
kubectl get policyreport -n "$NAMESPACE" -o json | python3 -c '
import json, sys
data = json.load(sys.stdin)
items = data.get("items", [])
passed = sum(int((i.get("summary") or {}).get("pass", 0)) for i in items)
failed = sum(int((i.get("summary") or {}).get("fail", 0)) + int((i.get("summary") or {}).get("error", 0)) for i in items)
print(f"PolicyReports={len(items)} pass={passed} fail={failed}")
assert passed > 0, "Expected at least 1 passing Kyverno PolicyReport entry"
assert failed == 0, f"Found {failed} failing Kyverno PolicyReport entries"
'

echo "✅ KYVERNO ADMISSION & DISA STIG PROOF PASSED (5 exact negative rejections + 1 positive pass + PolicyReport verified)."
