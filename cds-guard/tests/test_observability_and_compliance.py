"""Unit and negative tests for Prometheus metrics, Grafana dashboard JSON, and MITRE SAF HDF/CKL evidence."""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree as ET

from cds_guard.audit import AuditRecord, append_audit_record
from cds_guard.cli import main as cli_main
from cds_guard.compliance import generate_evidence
from cds_guard.metrics import render_prometheus_metrics

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_prometheus_metrics_export_and_reason_bucketing(tmp_path: Path) -> None:
    audit_log = tmp_path / "audit.jsonl"
    append_audit_record(
        audit_log,
        AuditRecord(
            timestamp="2026-12-10T00:00:00+00:00",
            bundle_id="b1",
            bundle_path="/tmp/b1",
            manifest_sha256="a" * 64,
            verdict="PASS",
            reasons=[],
            checks={"signature": True},
            duration_ms=42,
        ),
    )
    append_audit_record(
        audit_log,
        AuditRecord(
            timestamp="2026-12-10T00:01:00+00:00",
            bundle_id="b2",
            bundle_path="/tmp/b2",
            manifest_sha256="b" * 64,
            verdict="REJECT",
            reasons=["SHA256_MISMATCH: repo.bundle", "CRITICAL_CVE_FOUND: 1 critical CVE"],
            checks={"signature": True, "sha256_manifest": False},
            duration_ms=18,
        ),
    )

    out = render_prometheus_metrics(
        audit_log,
        cold_build_ms=564.0,
        warm_build_ms=50.0,
        cache_hit_ratio=1.0,
    )
    assert 'cds_guard_transfers_total{verdict="PASS"} 1' in out
    assert 'cds_guard_transfers_total{verdict="REJECT"} 1' in out
    assert "cds_guard_verification_duration_ms_sum 60" in out
    assert "cds_guard_verification_duration_ms_count 2" in out
    assert 'cds_guard_rejections_by_reason_total{reason="SHA256_MISMATCH"} 1' in out
    assert 'cds_guard_rejections_by_reason_total{reason="CRITICAL_CVE_FOUND"} 1' in out
    assert 'build_factory_duration_ms{enclave="high-side",cache_state="cold"} 564.0' in out
    assert 'build_factory_cache_hit_ratio{enclave="high-side"} 1.0000' in out

    prom_file = tmp_path / "metrics.prom"
    rc = cli_main(["metrics", "--audit-log", str(audit_log), "--output", str(prom_file)])
    assert rc == 0
    assert prom_file.is_file()


def test_prometheus_metrics_handles_missing_audit_log(tmp_path: Path) -> None:
    out = render_prometheus_metrics(tmp_path / "does-not-exist.jsonl")
    assert 'cds_guard_transfers_total{verdict="PASS"} 0' in out
    assert 'cds_guard_transfers_total{verdict="REJECT"} 0' in out


def test_grafana_dashboard_configmap_contains_valid_json() -> None:
    cm_path = REPO_ROOT / "infrastructure" / "observability" / "grafana-dashboard-cm.yaml"
    raw = cm_path.read_text(encoding="utf-8")
    # Extract indented JSON block under `build-factory-health.json: |`
    marker = "build-factory-health.json: |\n"
    assert marker in raw
    json_lines = [line[4:] for line in raw.split(marker, 1)[1].splitlines()]
    dashboard = json.loads("\n".join(json_lines))

    assert dashboard["uid"] == "airgap-build-factory-health"
    assert len(dashboard["panels"]) == 6
    exprs = " ".join(t["expr"] for p in dashboard["panels"] for t in p["targets"])
    for expected_metric in (
        "cds_guard_transfers_total",
        "cds_guard_rejections_by_reason_total",
        "cds_guard_verification_duration_ms_sum",
        "build_factory_duration_ms",
        "build_factory_cache_hit_ratio",
        "kyverno_policy_results_total",
    ):
        assert expected_metric in exprs


def test_compliance_evidence_clean_pass_hdf_and_ckl(tmp_path: Path) -> None:
    trivy = tmp_path / "trivy.json"
    trivy.write_text(json.dumps({"Results": [{"Vulnerabilities": []}]}), encoding="utf-8")
    pr = tmp_path / "policyreport.json"
    pr.write_text(json.dumps({"items": [{"summary": {"pass": 6, "fail": 0, "error": 0}}]}), encoding="utf-8")

    hdf_out = tmp_path / "hdf.json"
    ckl_out = tmp_path / "stig.ckl"
    rc = cli_main(
        [
            "evidence",
            "--trivy-report",
            str(trivy),
            "--policy-report",
            str(pr),
            "--hdf-out",
            str(hdf_out),
            "--ckl-out",
            str(ckl_out),
        ]
    )
    assert rc == 0

    hdf = json.loads(hdf_out.read_text(encoding="utf-8"))
    assert hdf["statistics"]["failed"] == 0
    assert hdf["statistics"]["passed"] == 4
    controls = hdf["profiles"][0]["controls"]
    assert all(c["results"][0]["status"] == "passed" for c in controls)
    assert any("RA-5" in c["tags"]["nist"] for c in controls)

    ckl_root = ET.fromstring(ckl_out.read_text(encoding="utf-8"))
    assert ckl_root.tag == "CHECKLIST"
    statuses = [el.text for el in ckl_root.findall(".//VULN/STATUS")]
    assert len(statuses) == 4
    assert all(s == "NotAFinding" for s in statuses)


def test_compliance_evidence_flags_critical_cve_and_kyverno_failure(tmp_path: Path) -> None:
    trivy = tmp_path / "trivy-fail.json"
    trivy.write_text(
        json.dumps({"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2026-0001", "Severity": "CRITICAL"}]}]}),
        encoding="utf-8",
    )
    pr = tmp_path / "policyreport-fail.json"
    pr.write_text(json.dumps({"items": [{"summary": {"pass": 3, "fail": 2, "error": 0}}]}), encoding="utf-8")

    hdf_out = tmp_path / "hdf.json"
    ckl_out = tmp_path / "stig.ckl"
    controls = generate_evidence(hdf_out=hdf_out, ckl_out=ckl_out, trivy_report=trivy, policy_report=pr)

    by_id = {c.control_id: c for c in controls}
    assert by_id["ABF-RA-5"].passed is False
    assert by_id["ABF-CM-6"].passed is False
    assert by_id["ABF-SI-7"].passed is False

    ckl_root = ET.fromstring(ckl_out.read_text(encoding="utf-8"))
    statuses = [el.text for el in ckl_root.findall(".//VULN/STATUS")]
    assert statuses.count("Open") == 3

    rc = cli_main(
        [
            "evidence",
            "--trivy-report",
            str(trivy),
            "--policy-report",
            str(pr),
            "--hdf-out",
            str(hdf_out),
            "--ckl-out",
            str(ckl_out),
        ]
    )
    assert rc == 1


def test_compliance_evidence_rejects_empty_policyreport_and_unverified_signatures(tmp_path: Path) -> None:
    trivy = tmp_path / "trivy-clean.json"
    trivy.write_text(json.dumps({"Results": [{"Vulnerabilities": []}]}), encoding="utf-8")
    empty_pr = tmp_path / "policyreport-empty.json"
    empty_pr.write_text(json.dumps({"items": []}), encoding="utf-8")
    bad_audit = tmp_path / "audit-bad-sig.jsonl"
    append_audit_record(
        bad_audit,
        AuditRecord(
            timestamp="2026-12-10T00:00:00+00:00",
            bundle_id="b-bad",
            bundle_path="/tmp/b-bad",
            manifest_sha256="c" * 64,
            verdict="REJECT",
            reasons=["INVALID_SIGNATURE"],
            checks={"signature": False},
            duration_ms=5,
        ),
    )

    controls = generate_evidence(
        hdf_out=tmp_path / "hdf-empty.json",
        ckl_out=tmp_path / "stig-empty.ckl",
        trivy_report=trivy,
        policy_report=empty_pr,
        audit_log=bad_audit,
    )
    by_id = {c.control_id: c for c in controls}
    assert by_id["ABF-CM-6"].passed is False
    assert by_id["ABF-SI-7"].passed is False
