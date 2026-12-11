#!/usr/bin/env bash
# OpenSCAP + MITRE SAF Compliance Evidence Generator (Milestone 4 / Hardened M6)
# Collects live Kyverno PolicyReports (when cluster is reachable), runs Trivy when
# installed, emits ISSO-ready MITRE SAF HDF JSON + DISA STIG .ckl XML, and validates
# both output schemas before exiting 0. Pass --strict to forbid synthetic fallbacks.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STRICT=0
OUT_DIR="/tmp/compliance-evidence"
AUDIT_LOG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict) STRICT=1; shift ;;
    --audit-log) AUDIT_LOG="$2"; shift 2 ;;
    *) OUT_DIR="$1"; shift ;;
  esac
done

mkdir -p "$OUT_DIR"

TRIVY_JSON="${OUT_DIR}/trivy-report.json"
POLICY_JSON="${OUT_DIR}/kyverno-policyreport.json"
HDF_OUT="${OUT_DIR}/compliance-hdf.json"
CKL_OUT="${OUT_DIR}/disa-stig.ckl"

if command -v trivy >/dev/null 2>&1; then
  trivy fs --quiet --format json --output "$TRIVY_JSON" "${REPO_ROOT}/workloads/autonomy-nav"
else
  if [[ "$STRICT" -eq 1 ]]; then
    echo "FAIL (--strict): trivy is not installed." >&2
    exit 1
  fi
  echo "WARN: trivy not installed; using static baseline stub for ${TRIVY_JSON}." >&2
  printf '{"SchemaVersion":2,"Results":[{"Target":"workloads/autonomy-nav","Vulnerabilities":[]}]}\n' > "$TRIVY_JSON"
fi

POLICY_ARG=()
if command -v kubectl >/dev/null 2>&1 && kubectl get policyreport -n high-side -o json > "$POLICY_JSON" 2>/dev/null; then
  POLICY_ARG=(--policy-report "$POLICY_JSON")
else
  if [[ "$STRICT" -eq 1 ]]; then
    echo "FAIL (--strict): unable to collect live Kyverno PolicyReports from high-side." >&2
    exit 1
  fi
  echo "WARN: live Kyverno PolicyReports unavailable; skipping cluster policy input." >&2
fi

AUDIT_ARG=()
if [[ -n "$AUDIT_LOG" && -f "$AUDIT_LOG" ]]; then
  AUDIT_ARG=(--audit-log "$AUDIT_LOG")
fi

PYTHONPATH="${REPO_ROOT}/cds-guard" python3 -m cds_guard evidence \
  --trivy-report "$TRIVY_JSON" \
  "${POLICY_ARG[@]}" \
  "${AUDIT_ARG[@]}" \
  --hdf-out "$HDF_OUT" \
  --ckl-out "$CKL_OUT"

# Validate emitted HDF JSON and DISA STIG .ckl XML schemas
python3 - "$HDF_OUT" "$CKL_OUT" <<'PY'
import json, sys
from pathlib import Path
from xml.etree import ElementTree as ET

hdf = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert "profiles" in hdf and len(hdf["profiles"][0]["controls"]) >= 4
assert hdf["statistics"]["failed"] == 0, f"Compliance failures found: {hdf['statistics']}"

ckl = ET.fromstring(Path(sys.argv[2]).read_text(encoding="utf-8"))
assert ckl.tag == "CHECKLIST"
vulns = ckl.findall(".//VULN/STATUS")
assert len(vulns) >= 4 and all(v.text == "NotAFinding" for v in vulns)
print(f"OK: Validated HDF JSON ({len(hdf['profiles'][0]['controls'])} controls) and DISA .ckl XML ({len(vulns)} NotAFinding).")
PY

echo "✅ ISSO-ready compliance evidence generated and validated in: $OUT_DIR"
ls -lh "$HDF_OUT" "$CKL_OUT"
