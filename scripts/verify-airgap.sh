#!/usr/bin/env bash
# Automated Air-Gap Proof Test (Milestone 1)
# Proves that pods inside `high-side` have ZERO external WAN egress while
# maintaining intra-namespace service connectivity.
set -euo pipefail

NAMESPACE="high-side"
PROBE_POD="airgap-egress-probe"
TARGET_POD="airgap-internal-echo"
TARGET_SVC="airgap-internal-echo"
IMAGE="${AIRGAP_PROBE_IMAGE:-busybox:1.36}"

cleanup() {
  kubectl delete pod -n "$NAMESPACE" "$PROBE_POD" "$TARGET_POD" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl delete svc -n "$NAMESPACE" "$TARGET_SVC" --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=== [1/4] Verifying high-side namespace and zero-egress NetworkPolicies ==="
kubectl get ns "$NAMESPACE" >/dev/null
kubectl get networkpolicy -n "$NAMESPACE" default-deny-all allow-intra-high-side allow-cluster-dns-only >/dev/null
echo "OK: Namespace and NetworkPolicies present."

echo "=== [2/4] Starting internal high-side echo service and probe pod ==="
kubectl run "$TARGET_POD" -n "$NAMESPACE" --image="$IMAGE" --restart=Never \
  --labels="app=airgap-internal-echo" \
  --command -- sh -c "while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK' | nc -l -p 8080; done" >/dev/null

kubectl expose pod "$TARGET_POD" -n "$NAMESPACE" --name="$TARGET_SVC" --port=8080 --target-port=8080 >/dev/null

kubectl run "$PROBE_POD" -n "$NAMESPACE" --image="$IMAGE" --restart=Never \
  --command -- sleep 300 >/dev/null

kubectl wait --for=condition=Ready pod/"$TARGET_POD" -n "$NAMESPACE" --timeout=60s >/dev/null
kubectl wait --for=condition=Ready pod/"$PROBE_POD" -n "$NAMESPACE" --timeout=60s >/dev/null

echo "=== [3/4] Negative Egress Tests (MUST FAIL) ==="
FAILURES=0

check_blocked() {
  local desc="$1"
  shift
  if kubectl exec -n "$NAMESPACE" "$PROBE_POD" -- "$@" >/dev/null 2>&1; then
    echo "FAIL: $desc SUCCEEDED (AIR-GAP VIOLATION!)"
    FAILURES=$((FAILURES + 1))
  else
    echo "PASS (Blocked as expected): $desc"
  fi
}

check_blocked "Direct external IP TCP 443 (1.1.1.1)" nc -z -w 3 1.1.1.1 443
check_blocked "Direct external IP TCP 80 (8.8.8.8)" nc -z -w 3 8.8.8.8 80
check_blocked "External HTTPS fetch (https://pypi.org)" wget -T 3 -qO- https://pypi.org
check_blocked "External HTTP fetch (http://example.com)" wget -T 3 -qO- http://example.com

echo "=== [4/4] Positive Intra-Enclave Test (MUST SUCCEED) ==="
if kubectl exec -n "$NAMESPACE" "$PROBE_POD" -- wget -T 3 -qO- "http://${TARGET_SVC}.${NAMESPACE}.svc.cluster.local:8080" | grep -q "OK"; then
  echo "PASS (Allowed as expected): Intra-namespace high-side service DNS + HTTP succeeded."
else
  echo "FAIL: Intra-namespace high-side service connectivity failed!"
  FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -gt 0 ]; then
  echo ""
  echo "❌ AIR-GAP PROOF FAILED ($FAILURES violation(s)). Verify your CNI enforces Kubernetes NetworkPolicies."
  exit 1
fi

echo ""
echo "✅ AIR-GAP PROOF PASSED: high-side enclave has 0 external egress and working intra-namespace networking."
