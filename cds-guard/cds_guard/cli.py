"""CLI entrypoint for cds-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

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
    return 2


if __name__ == "__main__":
    sys.exit(main())
