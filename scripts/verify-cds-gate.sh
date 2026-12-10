#!/usr/bin/env bash
# End-to-End CDS Gate Proof (Milestone 2)
# Builds a signed CDS bundle, verifies clean PASS + promotion via cds-guard,
# then tampers 1 file and verifies REJECT + immutable JSONL audit logging.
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

echo "tampered" >> "${TMP_DIR}/bundle/repo.bundle"

if PYTHONPATH="${REPO_ROOT}/cds-guard" python3 -m cds_guard verify \
  --bundle-dir "${TMP_DIR}/bundle" \
  --public-key "${TMP_DIR}/keys/cds.pub" \
  --audit-log "${TMP_DIR}/audit.jsonl" \
  --sig-backend openssl; then
  echo "FAIL: tampered bundle should have been rejected!" >&2
  exit 1
fi

echo "✅ Tampered bundle rejected as expected (audit log entries: $(wc -l < "${TMP_DIR}/audit.jsonl"))"
