#!/usr/bin/env bash
# End-to-End CDS Gate Proof (Milestone 2 / Hardened M6)
# Builds a signed CDS bundle, verifies clean PASS + promotion via cds-guard,
# tampers 1 file and verifies REJECT + non-overwrite, validates JSONL audit
# schema, and verifies Prometheus metrics export.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

"${REPO_ROOT}/scripts/build-cds-bundle.sh" \
  --output-dir "${TMP_DIR}/bundle" \
  --key-dir "${TMP_DIR}/keys" \
  --sig-backend openssl

PYTHONPATH="${REPO_ROOT}/cds-guard" python3 -m cds_guard verify \
  --bundle-dir "${TMP_DIR}/bundle" \
  --public-key "${TMP_DIR}/keys/cds.pub" \
  --audit-log "${TMP_DIR}/audit.jsonl" \
  --promote-dir "${TMP_DIR}/high-side-ingest" \
  --sig-backend openssl

test -f "${TMP_DIR}/high-side-ingest/repo.bundle"
PROMOTED_SHA_BEFORE="$(sha256sum "${TMP_DIR}/high-side-ingest/repo.bundle" | awk '{print $1}')"

echo "tampered" >> "${TMP_DIR}/bundle/repo.bundle"

if PYTHONPATH="${REPO_ROOT}/cds-guard" python3 -m cds_guard verify \
  --bundle-dir "${TMP_DIR}/bundle" \
  --public-key "${TMP_DIR}/keys/cds.pub" \
  --audit-log "${TMP_DIR}/audit.jsonl" \
  --promote-dir "${TMP_DIR}/high-side-ingest" \
  --sig-backend openssl; then
  echo "FAIL: tampered bundle should have been rejected!" >&2
  exit 1
fi

PROMOTED_SHA_AFTER="$(sha256sum "${TMP_DIR}/high-side-ingest/repo.bundle" | awk '{print $1}')"
if [[ "$PROMOTED_SHA_BEFORE" != "$PROMOTED_SHA_AFTER" ]]; then
  echo "FAIL: rejected tampered bundle modified promoted artifact!" >&2
  exit 1
fi

# Validate structured JSONL audit records and Prometheus metrics output
PYTHONPATH="${REPO_ROOT}/cds-guard" python3 - "${TMP_DIR}/audit.jsonl" <<'PY'
import json, sys
from pathlib import Path
from cds_guard.metrics import render_prometheus_metrics

audit_path = Path(sys.argv[1])
records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
assert len(records) == 2, f"Expected 2 audit records, got {len(records)}"
assert records[0]["verdict"] == "PASS" and records[0]["checks"]["signature"] is True
assert records[1]["verdict"] == "REJECT" and any("SHA256_MISMATCH" in r for r in records[1]["reasons"])

prom = render_prometheus_metrics(audit_path)
assert 'cds_guard_transfers_total{verdict="PASS"} 1' in prom
assert 'cds_guard_transfers_total{verdict="REJECT"} 1' in prom
assert 'cds_guard_rejections_by_reason_total{reason="SHA256_MISMATCH"} 1' in prom
print("OK: Verified promoted artifact integrity, 2 JSONL audit records, and Prometheus metrics.")
PY

echo "✅ CDS gate proof passed (clean PASS + promotion, tamper REJECT, audit JSONL + metrics verified)."
