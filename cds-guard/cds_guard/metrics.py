"""Prometheus text-format metrics exporter for cds-guard & build factory telemetry."""

from __future__ import annotations

import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_metrics(
    audit_log: Path,
    *,
    cold_build_ms: float | None = None,
    warm_build_ms: float | None = None,
    cache_hit_ratio: float | None = None,
) -> str:
    """Render Prometheus exposition metrics from a cds-guard JSONL audit log."""
    verdicts: Counter[str] = Counter()
    reason_codes: Counter[str] = Counter()
    duration_sum_ms = 0
    duration_count = 0

    if audit_log.is_file():
        for raw in audit_log.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line:
                continue
            rec = json.loads(line)
            verdict = str(rec.get("verdict", "UNKNOWN"))
            verdicts[verdict] += 1
            duration_sum_ms += int(rec.get("duration_ms", 0))
            duration_count += 1
            for reason in rec.get("reasons", []) or []:
                code = str(reason).split(":", 1)[0].split(" ", 1)[0].strip()
                if code:
                    reason_codes[code] += 1

    lines = [
        "# HELP cds_guard_transfers_total Total CDS bundle transfer evaluations by verdict.",
        "# TYPE cds_guard_transfers_total counter",
        f'cds_guard_transfers_total{{verdict="PASS"}} {verdicts.get("PASS", 0)}',
        f'cds_guard_transfers_total{{verdict="REJECT"}} {verdicts.get("REJECT", 0)}',
        "# HELP cds_guard_verification_duration_ms_sum Cumulative CDS bundle verification duration in ms.",
        "# TYPE cds_guard_verification_duration_ms_sum counter",
        f"cds_guard_verification_duration_ms_sum {duration_sum_ms}",
        "# HELP cds_guard_verification_duration_ms_count Total CDS bundle verifications timed.",
        "# TYPE cds_guard_verification_duration_ms_count counter",
        f"cds_guard_verification_duration_ms_count {duration_count}",
        "# HELP cds_guard_rejections_by_reason_total Rejected CDS transfers grouped by policy reason code.",
        "# TYPE cds_guard_rejections_by_reason_total counter",
    ]
    for code in sorted(reason_codes):
        lines.append(
            f'cds_guard_rejections_by_reason_total{{reason="{_escape_label(code)}"}} {reason_codes[code]}'
        )

    if cold_build_ms is not None or warm_build_ms is not None:
        lines.extend(
            [
                "# HELP build_factory_duration_ms Measured high-side offline build + HIL duration in ms.",
                "# TYPE build_factory_duration_ms gauge",
            ]
        )
        if cold_build_ms is not None:
            lines.append(f'build_factory_duration_ms{{enclave="high-side",cache_state="cold"}} {cold_build_ms}')
        if warm_build_ms is not None:
            lines.append(f'build_factory_duration_ms{{enclave="high-side",cache_state="warm"}} {warm_build_ms}')

    if cache_hit_ratio is not None:
        lines.extend(
            [
                "# HELP build_factory_cache_hit_ratio High-side offline build dependency/object cache hit ratio (0-1).",
                "# TYPE build_factory_cache_hit_ratio gauge",
                f'build_factory_cache_hit_ratio{{enclave="high-side"}} {cache_hit_ratio:.4f}',
            ]
        )

    return "\n".join(lines) + "\n"


def serve_metrics(audit_log: Path, host: str = "127.0.0.1", port: int = 9108) -> None:
    """Serve live /metrics over HTTP for Prometheus scraping."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path not in ("/metrics", "/"):
                self.send_response(404)
                self.end_headers()
                return
            body = render_prometheus_metrics(audit_log).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    HTTPServer((host, port), Handler).serve_forever()
