"""Unit and negative security tests for cds-guard."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from cds_guard.cli import main as cli_main
from cds_guard.validator import sha256_file, verify_bundle


def _generate_ec_keypair(key_dir: Path) -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / "cds.key"
    pub = key_dir / "cds.pub"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    return priv, pub


def _sign_file(priv_key: Path, target: Path, sig_out: Path) -> None:
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_key), "-out", str(sig_out), str(target)],
        check=True,
        capture_output=True,
    )


def _create_valid_bundle(
    bundle_dir: Path,
    priv_key: Path,
    *,
    trivy_vulns: list[dict[str, str]] | None = None,
    include_sbom: bool = True,
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    (bundle_dir / "wheelhouse").mkdir(exist_ok=True)
    (bundle_dir / "repo.bundle").write_bytes(b"GIT-BUNDLE-PAYLOAD-V1\n")
    (bundle_dir / "wheelhouse" / "autonomy_nav-0.1.0-py3-none-any.whl").write_bytes(b"PK\x03\x04wheel-bytes")

    if include_sbom:
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "name": "autonomy-nav", "version": "0.1.0"},
                {"type": "library", "name": "pytest", "version": "8.3.4"},
            ],
        }
        (bundle_dir / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2), encoding="utf-8")

    trivy = {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "autonomy-nav",
                "Vulnerabilities": trivy_vulns or [],
            }
        ],
    }
    (bundle_dir / "trivy-report.json").write_text(json.dumps(trivy, indent=2), encoding="utf-8")

    lines = []
    for path in sorted(p for p in bundle_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(bundle_dir).as_posix()
        lines.append(f"{sha256_file(path)}  {rel}")
    manifest = bundle_dir / "sha256sums.txt"
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _sign_file(priv_key, manifest, bundle_dir / "sha256sums.txt.sig")


def test_clean_bundle_passes_and_promotes(tmp_path: Path) -> None:
    priv, pub = _generate_ec_keypair(tmp_path / "keys")
    bundle = tmp_path / "staging" / "bundle-001"
    promote = tmp_path / "high-side" / "bundle-001"
    audit = tmp_path / "audit.jsonl"

    _create_valid_bundle(bundle, priv)
    res = verify_bundle(bundle, pub, audit_log=audit, promote_dir=promote, sig_backend="openssl")

    assert res.passed is True
    assert res.reasons == []
    assert all(res.checks.values())
    assert (promote / "repo.bundle").is_file()

    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["verdict"] == "PASS"
    assert records[0]["bundle_id"] == "bundle-001"


def test_tampered_artifact_rejected(tmp_path: Path) -> None:
    priv, pub = _generate_ec_keypair(tmp_path / "keys")
    bundle = tmp_path / "staging" / "bundle-tampered"
    promote = tmp_path / "high-side" / "bundle-tampered"
    audit = tmp_path / "audit.jsonl"

    _create_valid_bundle(bundle, priv)
    # Tamper 1 byte in repo.bundle after signing
    (bundle / "repo.bundle").write_bytes(b"GIT-BUNDLE-PAYLOAD-EVIL\n")

    res = verify_bundle(bundle, pub, audit_log=audit, promote_dir=promote, sig_backend="openssl")

    assert res.passed is False
    assert res.checks["sha256_manifest"] is False
    assert any("SHA256_MISMATCH" in r for r in res.reasons)
    assert not promote.exists()

    record = json.loads(audit.read_text(encoding="utf-8").strip())
    assert record["verdict"] == "REJECT"


def test_missing_sbom_rejected(tmp_path: Path) -> None:
    priv, pub = _generate_ec_keypair(tmp_path / "keys")
    bundle = tmp_path / "staging" / "bundle-no-sbom"
    _create_valid_bundle(bundle, priv, include_sbom=False)

    res = verify_bundle(bundle, pub, sig_backend="openssl")

    assert res.passed is False
    assert res.checks["sbom"] is False
    assert any("MISSING_SBOM" in r for r in res.reasons)


def test_critical_cve_rejected(tmp_path: Path) -> None:
    priv, pub = _generate_ec_keypair(tmp_path / "keys")
    bundle = tmp_path / "staging" / "bundle-cve"
    _create_valid_bundle(
        bundle,
        priv,
        trivy_vulns=[{"VulnerabilityID": "CVE-2026-99999", "Severity": "CRITICAL"}],
    )

    res = verify_bundle(bundle, pub, sig_backend="openssl")

    assert res.passed is False
    assert res.checks["cve_policy"] is False
    assert any("CRITICAL_CVE_FOUND" in r for r in res.reasons)


def test_invalid_signature_rejected(tmp_path: Path) -> None:
    priv, _ = _generate_ec_keypair(tmp_path / "keys-a")
    _, wrong_pub = _generate_ec_keypair(tmp_path / "keys-b")
    bundle = tmp_path / "staging" / "bundle-badsig"
    _create_valid_bundle(bundle, priv)

    res = verify_bundle(bundle, wrong_pub, sig_backend="openssl")

    assert res.passed is False
    assert res.checks["signature"] is False
    assert any("INVALID_SIGNATURE" in r for r in res.reasons)


def test_unlisted_smuggled_file_rejected(tmp_path: Path) -> None:
    priv, pub = _generate_ec_keypair(tmp_path / "keys")
    bundle = tmp_path / "staging" / "bundle-smuggled"
    _create_valid_bundle(bundle, priv)
    (bundle / "smuggled-payload.bin").write_bytes(b"sneaky")

    res = verify_bundle(bundle, pub, sig_backend="openssl")

    assert res.passed is False
    assert any("UNLISTED_FILE" in r for r in res.reasons)


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    priv, pub = _generate_ec_keypair(tmp_path / "keys")
    bundle = tmp_path / "staging" / "bundle-cli"
    _create_valid_bundle(bundle, priv)

    rc_pass = cli_main(
        ["verify", "--bundle-dir", str(bundle), "--public-key", str(pub), "--sig-backend", "openssl", "--json"]
    )
    assert rc_pass == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "PASS"

    (bundle / "repo.bundle").write_bytes(b"corrupted")
    rc_fail = cli_main(
        ["verify", "--bundle-dir", str(bundle), "--public-key", str(pub), "--sig-backend", "openssl"]
    )
    assert rc_fail == 1
