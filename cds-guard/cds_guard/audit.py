"""Append-only JSONL audit logging for CDS transfer decisions (NIST AU-2 / AU-9)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(frozen=True)
class AuditRecord:
    timestamp: str
    bundle_id: str
    bundle_path: str
    manifest_sha256: str
    verdict: str  # "PASS" | "REJECT"
    reasons: list[str]
    checks: dict[str, bool]
    duration_ms: int
    promoted_to: str | None = None

    @staticmethod
    def now_iso() -> str:
        return datetime.now(UTC).isoformat()


def append_audit_record(audit_log: Path, record: AuditRecord) -> None:
    """Append a single immutable JSONL audit record to audit_log."""
    audit_log.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(asdict(record), sort_keys=True)
    with audit_log.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")
