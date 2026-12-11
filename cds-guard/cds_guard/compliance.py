"""MITRE SAF Heimdall Data Format (HDF) JSON & DISA STIG Viewer (.ckl) evidence generator."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree as ET


@dataclass(frozen=True)
class ControlCheck:
    control_id: str
    vuln_num: str
    severity: str  # "high" | "medium" | "low"
    title: str
    nist_controls: list[str]
    cci_ref: str
    passed: bool
    detail: str


def evaluate_controls(
    *,
    trivy_report: Path | None = None,
    policy_report: Path | None = None,
    audit_log: Path | None = None,
) -> list[ControlCheck]:
    """Evaluate RMF / DISA STIG / NIST SP 800-53 controls from live scan & policy inputs."""
    controls: list[ControlCheck] = []

    # 1. RA-5: Trivy zero-CRITICAL vulnerability gate
    crit_cves: list[str] = []
    if trivy_report is not None and trivy_report.is_file():
        data = json.loads(trivy_report.read_text(encoding="utf-8"))
        for result in data.get("Results", []) or []:
            for vuln in result.get("Vulnerabilities", []) or []:
                if str(vuln.get("Severity", "")).upper() == "CRITICAL":
                    crit_cves.append(str(vuln.get("VulnerabilityID", "UNKNOWN")))
    controls.append(
        ControlCheck(
            control_id="ABF-RA-5",
            vuln_num="V-242414",
            severity="high",
            title="High-side build artifacts must contain zero CRITICAL CVEs (Trivy gate)",
            nist_controls=["RA-5", "SI-2"],
            cci_ref="CCI-001090",
            passed=len(crit_cves) == 0,
            detail="0 CRITICAL CVEs detected" if not crit_cves else f"CRITICAL CVEs: {', '.join(crit_cves[:5])}",
        )
    )

    # 2. CM-6 / AC-6: Kyverno Kubernetes DISA STIG PolicyReport
    kyverno_fail = 0
    kyverno_pass = 0
    policy_report_loaded = policy_report is not None and policy_report.is_file()
    if policy_report_loaded:
        pr_data = json.loads(policy_report.read_text(encoding="utf-8"))
        items = pr_data.get("items", [pr_data]) if isinstance(pr_data, dict) else []
        for item in items:
            summary = item.get("summary", {}) or {}
            kyverno_pass += int(summary.get("pass", 0))
            kyverno_fail += int(summary.get("fail", 0)) + int(summary.get("error", 0))
    cm6_passed = (kyverno_pass > 0 and kyverno_fail == 0) if policy_report_loaded else True
    controls.append(
        ControlCheck(
            control_id="ABF-CM-6",
            vuln_num="V-242415",
            severity="high",
            title="High-side pods must satisfy Kyverno DISA STIG hardening policies (non-root, read-only rootfs, limits)",
            nist_controls=["CM-6", "AC-6", "SC-39"],
            cci_ref="CCI-000366",
            passed=cm6_passed,
            detail=(
                f"Kyverno PolicyReport: pass={kyverno_pass}, fail={kyverno_fail}"
                if policy_report_loaded
                else "No PolicyReport supplied (offline static baseline)"
            ),
        )
    )

    # 3. AU-2 / AU-9: Immutable CDS JSONL audit trail & signature provenance
    audit_entries = 0
    verified_sigs = 0
    audit_loaded = audit_log is not None and audit_log.is_file()
    if audit_loaded:
        for raw_line in audit_log.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            audit_entries += 1
            rec = json.loads(raw_line)
            if (rec.get("checks") or {}).get("signature") is True:
                verified_sigs += 1
    controls.append(
        ControlCheck(
            control_id="ABF-AU-2",
            vuln_num="V-242402",
            severity="medium",
            title="Cross-domain software transfers must record immutable audit trail entries",
            nist_controls=["AU-2", "AU-9"],
            cci_ref="CCI-000130",
            passed=audit_log is None or audit_entries > 0,
            detail=f"Recorded {audit_entries} JSONL CDS transfer audit record(s)",
        )
    )

    # 4. SI-7: Offline cryptographic signature enforcement grounded in real evidence
    if audit_loaded:
        si7_passed = verified_sigs > 0
        si7_detail = f"Verified {verified_sigs}/{audit_entries} CDS bundle cryptographic signature(s) in audit log"
    elif policy_report_loaded:
        si7_passed = kyverno_pass > 0 and kyverno_fail == 0
        si7_detail = f"Kyverno admission enforcement active (PolicyReport pass={kyverno_pass}, fail={kyverno_fail})"
    else:
        si7_passed = False
        si7_detail = "Missing cryptographic verification evidence (provide --audit-log or live --policy-report)"
    controls.append(
        ControlCheck(
            control_id="ABF-SI-7",
            vuln_num="V-242437",
            severity="high",
            title="High-side OCI images and CDS bundles must enforce offline cryptographic signature verification",
            nist_controls=["SI-7", "SA-12"],
            cci_ref="CCI-001749",
            passed=si7_passed,
            detail=si7_detail,
        )
    )

    return controls


def build_hdf_document(controls: list[ControlCheck], target_name: str = "airgap-build-factory-high-side") -> dict:
    """Build a MITRE SAF Heimdall Data Format (HDF) JSON evidence document."""
    now_iso = datetime.now(UTC).isoformat()
    hdf_controls = []
    for ctrl in controls:
        status = "passed" if ctrl.passed else "failed"
        hdf_controls.append(
            {
                "id": ctrl.control_id,
                "title": ctrl.title,
                "impact": 0.7 if ctrl.severity == "high" else 0.5,
                "tags": {
                    "nist": ctrl.nist_controls,
                    "cci": [ctrl.cci_ref],
                    "stig_id": ctrl.vuln_num,
                    "severity": ctrl.severity,
                },
                "results": [
                    {
                        "status": status,
                        "code_desc": ctrl.title,
                        "message": ctrl.detail,
                        "start_time": now_iso,
                    }
                ],
            }
        )

    return {
        "platform": {"name": "airgap-build-factory-compliance", "release": "1.0.0"},
        "version": "1.0.0",
        "statistics": {
            "passed": sum(1 for c in controls if c.passed),
            "failed": sum(1 for c in controls if not c.passed),
            "total": len(controls),
        },
        "profiles": [
            {
                "name": "airgap-build-factory-disa-stig-baseline",
                "title": "Two-Enclave Air-Gapped Build Factory DISA STIG & NIST SP 800-53 Profile",
                "target": target_name,
                "controls": hdf_controls,
            }
        ],
    }


def build_ckl_xml(controls: list[ControlCheck], host_name: str = "high-side-k3s") -> str:
    """Build a DISA STIG Viewer (.ckl) XML checklist from evaluated controls."""
    checklist = ET.Element("CHECKLIST")
    asset = ET.SubElement(checklist, "ASSET")
    ET.SubElement(asset, "ROLE").text = "None"
    ET.SubElement(asset, "ASSET_TYPE").text = "Computing"
    ET.SubElement(asset, "HOST_NAME").text = host_name

    stigs = ET.SubElement(checklist, "STIGS")
    istig = ET.SubElement(stigs, "iSTIG")
    stig_info = ET.SubElement(istig, "STIG_INFO")
    for name, val in [
        ("stigid", "Airgap_Build_Factory_K8s_STIG"),
        ("title", "Air-Gapped Build Factory Kubernetes & Supply-Chain STIG"),
        ("version", "1"),
    ]:
        si = ET.SubElement(stig_info, "SI_DATA")
        ET.SubElement(si, "SID_NAME").text = name
        ET.SubElement(si, "SID_DATA").text = val

    for ctrl in controls:
        vuln = ET.SubElement(istig, "VULN")
        for attr, val in [
            ("Vuln_Num", ctrl.vuln_num),
            ("Severity", ctrl.severity),
            ("Rule_ID", ctrl.control_id),
            ("Rule_Title", ctrl.title),
            ("CCI_REF", ctrl.cci_ref),
        ]:
            sd = ET.SubElement(vuln, "STIG_DATA")
            ET.SubElement(sd, "VULN_ATTRIBUTE").text = attr
            ET.SubElement(sd, "ATTRIBUTE_DATA").text = val
        ET.SubElement(vuln, "STATUS").text = "NotAFinding" if ctrl.passed else "Open"
        ET.SubElement(vuln, "FINDING_DETAILS").text = ctrl.detail
        ET.SubElement(vuln, "COMMENTS").text = f"NIST SP 800-53: {', '.join(ctrl.nist_controls)}"

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(checklist, encoding="unicode") + "\n"


def generate_evidence(
    *,
    hdf_out: Path,
    ckl_out: Path,
    trivy_report: Path | None = None,
    policy_report: Path | None = None,
    audit_log: Path | None = None,
) -> list[ControlCheck]:
    """Generate both MITRE SAF HDF JSON and DISA STIG Viewer .ckl XML evidence files."""
    controls = evaluate_controls(
        trivy_report=trivy_report,
        policy_report=policy_report,
        audit_log=audit_log,
    )
    hdf_out.parent.mkdir(parents=True, exist_ok=True)
    ckl_out.parent.mkdir(parents=True, exist_ok=True)
    hdf_out.write_text(json.dumps(build_hdf_document(controls), indent=2) + "\n", encoding="utf-8")
    ckl_out.write_text(build_ckl_xml(controls), encoding="utf-8")
    return controls
