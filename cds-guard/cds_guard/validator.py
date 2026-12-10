"""Core CDS bundle validation logic: signatures, SHA-256 manifest, SBOM, and Trivy CVE gate."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from .audit import AuditRecord, append_audit_record

MANIFEST_FILE = "sha256sums.txt"
SIGNATURE_FILE = "sha256sums.txt.sig"
SBOM_FILE = "sbom.cdx.json"
TRIVY_FILE = "trivy-report.json"

REQUIRED_FILES = {MANIFEST_FILE, SIGNATURE_FILE, SBOM_FILE, TRIVY_FILE}
ALLOWED_UNHASHED = {MANIFEST_FILE, SIGNATURE_FILE}


@dataclass
class ValidationResult:
    passed: bool
    bundle_id: str
    manifest_sha256: str
    reasons: list[str] = field(default_factory=list)
    checks: dict[str, bool] = field(default_factory=dict)
    duration_ms: int = 0
    promoted_to: str | None = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_manifest(manifest_path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Malformed manifest line: {raw_line!r}")
        digest, relpath = parts[0].lower(), parts[1].lstrip("./")
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"Invalid SHA-256 digest in manifest: {digest!r}")
        entries[relpath] = digest
    return entries


def _verify_signature(
    manifest_path: Path,
    sig_path: Path,
    public_key: Path,
    sig_backend: str = "auto",
) -> tuple[bool, str]:
    if not public_key.is_file():
        return False, f"PUBLIC_KEY_MISSING: {public_key}"

    backend = sig_backend
    if backend == "auto":
        backend = "cosign" if shutil.which("cosign") else "openssl"

    if backend == "cosign":
        cmd = [
            "cosign",
            "verify-blob",
            "--offline",
            "--insecure-ignore-tlog",
            "--key",
            str(public_key),
            "--signature",
            str(sig_path),
            str(manifest_path),
        ]
    elif backend == "openssl":
        cmd = [
            "openssl",
            "dgst",
            "-sha256",
            "-verify",
            str(public_key),
            "-signature",
            str(sig_path),
            str(manifest_path),
        ]
    else:
        return False, f"UNSUPPORTED_SIG_BACKEND: {backend}"

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()[:1]
        msg = detail[0] if detail else "signature verification failed"
        return False, f"INVALID_SIGNATURE ({backend}): {msg}"
    return True, ""


def _verify_sbom(sbom_path: Path) -> tuple[bool, str]:
    try:
        data = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"INVALID_SBOM_JSON: {exc}"

    if data.get("bomFormat") != "CycloneDX":
        return False, f"INVALID_SBOM_FORMAT: expected CycloneDX, got {data.get('bomFormat')!r}"
    if not data.get("specVersion"):
        return False, "INVALID_SBOM_SCHEMA: missing specVersion"
    components = data.get("components")
    if not isinstance(components, list) or len(components) == 0:
        return False, "EMPTY_SBOM_COMPONENTS: CycloneDX SBOM must list at least 1 component"
    return True, ""


def _verify_trivy_policy(trivy_path: Path, max_high: int | None = None) -> tuple[bool, list[str]]:
    try:
        data = json.loads(trivy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, [f"INVALID_TRIVY_JSON: {exc}"]

    criticals: list[str] = []
    highs: list[str] = []
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            sev = str(vuln.get("Severity", "")).upper()
            vid = str(vuln.get("VulnerabilityID", "UNKNOWN"))
            if sev == "CRITICAL":
                criticals.append(vid)
            elif sev == "HIGH":
                highs.append(vid)

    reasons: list[str] = []
    if criticals:
        reasons.append(f"CRITICAL_CVE_FOUND: {len(criticals)} critical CVE(s): {', '.join(criticals[:5])}")
    if max_high is not None and len(highs) > max_high:
        reasons.append(f"HIGH_CVE_THRESHOLD_EXCEEDED: {len(highs)} > {max_high}")
    return len(reasons) == 0, reasons


def verify_bundle(
    bundle_dir: Path,
    public_key: Path,
    audit_log: Path | None = None,
    promote_dir: Path | None = None,
    sig_backend: str = "auto",
    max_high_cves: int | None = None,
) -> ValidationResult:
    """Validate a staged CDS bundle and optionally promote it on PASS."""
    started = time.monotonic()
    bundle_dir = bundle_dir.resolve()
    bundle_id = bundle_dir.name
    reasons: list[str] = []
    checks: dict[str, bool] = {
        "required_files": False,
        "signature": False,
        "sha256_manifest": False,
        "sbom": False,
        "cve_policy": False,
    }

    manifest_path = bundle_dir / MANIFEST_FILE
    sig_path = bundle_dir / SIGNATURE_FILE
    sbom_path = bundle_dir / SBOM_FILE
    trivy_path = bundle_dir / TRIVY_FILE

    manifest_sha = sha256_file(manifest_path) if manifest_path.is_file() else "MISSING"

    # 1. Required files check
    missing_req = sorted(f for f in REQUIRED_FILES if not (bundle_dir / f).is_file())
    if missing_req:
        for f in missing_req:
            if f == SBOM_FILE:
                reasons.append(f"MISSING_SBOM: {f}")
            elif f == TRIVY_FILE:
                reasons.append(f"MISSING_TRIVY_REPORT: {f}")
            elif f == SIGNATURE_FILE:
                reasons.append(f"MISSING_SIGNATURE: {f}")
            else:
                reasons.append(f"MISSING_REQUIRED_FILE: {f}")
    else:
        checks["required_files"] = True

    # 2. Cryptographic signature verification
    if manifest_path.is_file() and sig_path.is_file():
        sig_ok, sig_err = _verify_signature(manifest_path, sig_path, public_key, sig_backend=sig_backend)
        checks["signature"] = sig_ok
        if not sig_ok:
            reasons.append(sig_err)

    # 3. SHA-256 manifest verification + strict allowlist (no unlisted files smuggled in)
    if manifest_path.is_file():
        try:
            expected = _parse_manifest(manifest_path)
            manifest_ok = True
            for relpath, expected_digest in expected.items():
                target = bundle_dir / relpath
                if not target.is_file():
                    reasons.append(f"MISSING_MANIFEST_FILE: {relpath}")
                    manifest_ok = False
                    continue
                actual_digest = sha256_file(target)
                if actual_digest != expected_digest:
                    reasons.append(
                        f"SHA256_MISMATCH: {relpath} (expected {expected_digest[:12]}, got {actual_digest[:12]})"
                    )
                    manifest_ok = False

            # Ensure no unexpected/unverified files exist in bundle_dir
            actual_files = {
                p.relative_to(bundle_dir).as_posix()
                for p in bundle_dir.rglob("*")
                if p.is_file()
            }
            unlisted = sorted(actual_files - set(expected.keys()) - ALLOWED_UNHASHED)
            if unlisted:
                reasons.append(f"UNLISTED_FILE: {', '.join(unlisted)}")
                manifest_ok = False

            # Ensure required SBOM and Trivy report are covered by the signed manifest
            for must_hash in (SBOM_FILE, TRIVY_FILE):
                if must_hash not in expected:
                    reasons.append(f"UNHASHED_REQUIRED_FILE: {must_hash}")
                    manifest_ok = False

            checks["sha256_manifest"] = manifest_ok
        except ValueError as exc:
            reasons.append(f"INVALID_MANIFEST: {exc}")

    # 4. CycloneDX SBOM validation
    if sbom_path.is_file():
        sbom_ok, sbom_err = _verify_sbom(sbom_path)
        checks["sbom"] = sbom_ok
        if not sbom_ok:
            reasons.append(sbom_err)

    # 5. Trivy zero-CRITICAL CVE policy gate
    if trivy_path.is_file():
        cve_ok, cve_errs = _verify_trivy_policy(trivy_path, max_high=max_high_cves)
        checks["cve_policy"] = cve_ok
        reasons.extend(cve_errs)

    passed = all(checks.values()) and len(reasons) == 0
    promoted_to: str | None = None

    if passed and promote_dir is not None:
        promote_dir = promote_dir.resolve()
        if promote_dir.exists():
            shutil.rmtree(promote_dir)
        shutil.copytree(bundle_dir, promote_dir)
        promoted_to = str(promote_dir)

    duration_ms = int((time.monotonic() - started) * 1000)
    result = ValidationResult(
        passed=passed,
        bundle_id=bundle_id,
        manifest_sha256=manifest_sha,
        reasons=reasons,
        checks=checks,
        duration_ms=duration_ms,
        promoted_to=promoted_to,
    )

    if audit_log is not None:
        append_audit_record(
            audit_log,
            AuditRecord(
                timestamp=AuditRecord.now_iso(),
                bundle_id=bundle_id,
                bundle_path=str(bundle_dir),
                manifest_sha256=manifest_sha,
                verdict="PASS" if passed else "REJECT",
                reasons=reasons,
                checks=checks,
                duration_ms=duration_ms,
                promoted_to=promoted_to,
            ),
        )

    return result
