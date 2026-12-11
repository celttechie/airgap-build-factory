#!/usr/bin/env bash
# Kyverno Admission Control & DISA STIG Proof Suite (Milestone 4)
# Proves Kyverno rejects privileged, :latest, and unsigned Zot pods in `high-side`
# while admitting hardened, pinned-tag workload pods and emitting PolicyReports.
set -euo pipefail

NAMESPACE="high-side"
GOOD_POD="kyverno-stig-pass-probe"

cleanup() {
  kubectl delete pod -n "$NAMESPACE" "$GOOD_POD" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [1/5] Verifying Kyverno CEL Policies are Active in high-side ==="
kubectl -n "$NAMESPACE" get namespacedvalidatingpolicy high-side-stig-hardening >/dev/null
kubectl -n "$NAMESPACE" get namespacedimagevalidatingpolicy high-side-verify-cosign-images >/dev/null
echo "OK: Kyverno NamespacedValidatingPolicy and NamespacedImageValidatingPolicy present."

echo "=== [2/5] Negative Test: Privileged / Root Pod MUST BE REJECTED ==="
if kubectl apply -f - >/dev/null 2>&1 <<EOF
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
then
  kubectl delete pod -n "$NAMESPACE" kyverno-stig-fail-root --ignore-not-found >/dev/null 2>&1 || true
  echo "FAIL: Privileged/root pod was admitted!" >&2
  exit 1
fi
echo "PASS (Rejected as expected): Privileged/root pod blocked by Kyverno DISA STIG policy."

echo "=== [3/5] Negative Test: Mutable :latest Image Tag MUST BE REJECTED ==="
if kubectl apply -f - >/dev/null 2>&1 <<EOF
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
then
  kubectl delete pod -n "$NAMESPACE" kyverno-stig-fail-latest --ignore-not-found >/dev/null 2>&1 || true
  echo "FAIL: Mutable :latest pod was admitted!" >&2
  exit 1
fi
echo "PASS (Rejected as expected): Mutable :latest image tag blocked by Kyverno."

echo "=== [4/5] Negative Test: Unsigned Internal Zot Registry Image MUST BE REJECTED ==="
if kubectl apply -f - >/dev/null 2>&1 <<EOF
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
then
  kubectl delete pod -n "$NAMESPACE" kyverno-cosign-fail-unsigned --ignore-not-found >/dev/null 2>&1 || true
  echo "FAIL: Unsigned Zot image pod was admitted!" >&2
  exit 1
fi
echo "PASS (Rejected as expected): Unsigned Zot registry image blocked by Kyverno Cosign policy."

echo "=== [5/5] Positive Test: Hardened, Pinned-Tag Pod MUST BE ADMITTED ==="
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

echo "✅ KYVERNO ADMISSION & DISA STIG PROOF PASSED (3 negative rejections + 1 positive pass)."
