"""CLI entrypoint for cds-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .compliance import generate_evidence
from .metrics import render_prometheus_metrics, serve_metrics
from .validator import verify_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cds-guard",
        description="Cross-Domain Solution (CDS) supply-chain transfer validator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify a staged CDS transfer bundle.")
    v.add_argument("--bundle-dir", type=Path, required=True, help="Path to staged CDS bundle directory.")
    v.add_argument("--public-key", type=Path, required=True, help="Path to offline verification public key.")
    v.add_argument("--audit-log", type=Path, default=None, help="Path to append-only JSONL audit log.")
    v.add_argument("--promote-dir", type=Path, default=None, help="Destination directory on PASS.")
    v.add_argument(
        "--sig-backend",
        choices=["auto", "cosign", "openssl"],
        default="auto",
        help="Signature verification backend (default: auto).",
    )
    v.add_argument(
        "--max-high-cves",
        type=int,
        default=None,
        help="Optional maximum allowed HIGH CVEs (CRITICAL is always 0).",
    )
    v.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output.")

    m = sub.add_parser("metrics", help="Export or serve Prometheus metrics from the CDS audit log.")
    m.add_argument("--audit-log", type=Path, required=True, help="Path to JSONL audit log.")
    m.add_argument("--output", type=Path, default=None, help="Write .prom textfile instead of stdout.")
    m.add_argument("--cold-build-ms", type=float, default=None, help="Optional measured cold build ms.")
    m.add_argument("--warm-build-ms", type=float, default=None, help="Optional measured warm build ms.")
    m.add_argument("--cache-hit-ratio", type=float, default=None, help="Optional cache hit ratio (0.0-1.0).")
    m.add_argument("--serve", action="store_true", help="Serve /metrics over HTTP.")
    m.add_argument("--host", default="127.0.0.1", help="HTTP listen host (default: 127.0.0.1).")
    m.add_argument("--port", type=int, default=9108, help="HTTP listen port (default: 9108).")

    e = sub.add_parser("evidence", help="Generate MITRE SAF HDF JSON and DISA STIG .ckl checklist.")
    e.add_argument("--trivy-report", type=Path, default=None, help="Path to Trivy JSON report.")
    e.add_argument("--policy-report", type=Path, default=None, help="Path to Kyverno PolicyReport JSON.")
    e.add_argument("--audit-log", type=Path, default=None, help="Path to cds-guard JSONL audit log.")
    e.add_argument("--hdf-out", type=Path, required=True, help="Output path for MITRE SAF HDF JSON.")
    e.add_argument("--ckl-out", type=Path, required=True, help="Output path for DISA STIG .ckl XML.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify":
        res = verify_bundle(
            bundle_dir=args.bundle_dir,
            public_key=args.public_key,
            audit_log=args.audit_log,
            promote_dir=args.promote_dir,
            sig_backend=args.sig_backend,
            max_high_cves=args.max_high_cves,
        )
        if args.as_json:
            print(
                json.dumps(
                    {
                        "verdict": "PASS" if res.passed else "REJECT",
                        "bundle_id": res.bundle_id,
                        "manifest_sha256": res.manifest_sha256,
                        "checks": res.checks,
                        "reasons": res.reasons,
                        "duration_ms": res.duration_ms,
                        "promoted_to": res.promoted_to,
                    },
                    indent=2,
                )
            )
        else:
            verdict = "PASS" if res.passed else "REJECT"
            print(f"[cds-guard] {verdict} bundle={res.bundle_id} duration_ms={res.duration_ms}")
            for name, ok in res.checks.items():
                print(f"  - {name}: {'OK' if ok else 'FAIL'}")
            for reason in res.reasons:
                print(f"  ! {reason}")
            if res.promoted_to:
                print(f"  -> promoted to: {res.promoted_to}")
        return 0 if res.passed else 1
    if args.command == "metrics":
        if args.serve:
            serve_metrics(args.audit_log, host=args.host, port=args.port)
            return 0
        payload = render_prometheus_metrics(
            args.audit_log,
            cold_build_ms=args.cold_build_ms,
            warm_build_ms=args.warm_build_ms,
            cache_hit_ratio=args.cache_hit_ratio,
        )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload, encoding="utf-8")
        else:
            print(payload, end="")
        return 0
    if args.command == "evidence":
        controls = generate_evidence(
            hdf_out=args.hdf_out,
            ckl_out=args.ckl_out,
            trivy_report=args.trivy_report,
            policy_report=args.policy_report,
            audit_log=args.audit_log,
        )
        failed = [c for c in controls if not c.passed]
        print(
            f"[cds-guard] evidence generated: passed={len(controls) - len(failed)} "
            f"failed={len(failed)} hdf={args.hdf_out} ckl={args.ckl_out}"
        )
        return 0 if not failed else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
