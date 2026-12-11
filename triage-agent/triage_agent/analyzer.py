"""Offline LLM + deterministic heuristic RCA engine with Prometheus metrics."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from collections import Counter

from .models import VALID_CATEGORIES, BuildFailureEvent, TriageReport

_METRICS_BY_CATEGORY: Counter[str] = Counter()
_METRICS_LATENCY_MS_SUM = 0
_METRICS_LATENCY_COUNT = 0

_ERROR_LINE_RE = re.compile(
    r"(error:|fatal:|assertionerror|failed|violation|denied|could not find|cve-|exit code [1-9])",
    re.IGNORECASE,
)


def resolve_owner(event: BuildFailureEvent) -> str:
    """Resolve responsible engineer from CODEOWNERS path prefixes or commit author."""
    for changed in event.changed_files:
        for prefix, owner in event.codeowners.items():
            if changed.startswith(prefix.lstrip("/")):
                return owner.lstrip("@")
    return event.author.lstrip("@")


def extract_failing_lines(log_excerpt: str, limit: int = 5) -> list[str]:
    """Extract the most relevant error/failure lines from CI logs."""
    matches = [line.strip() for line in log_excerpt.splitlines() if line.strip() and _ERROR_LINE_RE.search(line)]
    if matches:
        return matches[:limit]
    non_empty = [line.strip() for line in log_excerpt.splitlines() if line.strip()]
    return non_empty[-limit:]


def _heuristic_classify(event: BuildFailureEvent) -> tuple[str, str, str]:
    """Deterministic offline classifier for fallback and grounding validation."""
    text = f"{event.failing_step}\n{event.log_excerpt}\n{event.git_diff}".lower()

    if any(k in text for k in ("disa stig", "kyverno", "cosign", "critical_cve", "trivy", "cve-", "denied the request")):
        return (
            "compliance-gate",
            "Workload or artifact failed High-Side compliance/security admission or CVE gate.",
            "Fix the violated STIG/Kyverno control or remediate the CRITICAL CVE on low-side, re-sign the CDS bundle, and re-submit through cds-guard.",
        )
    if any(k in text for k in ("pip_no_index", "no matching distribution", "could not find a version", "conan", "package not found", "wheelhouse")):
        return (
            "dependency-drift",
            "High-side offline build referenced a Python/Conan dependency missing from the internal package mirror.",
            "Pin the missing dependency in requirements.txt or conanfile.txt, rebuild the signed low-side CDS wheelhouse/Conan bundle, and ingest via cds-guard.",
        )
    if any(k in text for k in ("assertionerror", "pytest", "hil", "cot", "dil", "test_hil_sim", "test_planner", "test_waypoint")):
        return (
            "sim-test-regression",
            "Automated HIL/SITL simulation or unit test assertion failed against the latest commit.",
            "Reproduce locally with `make test-m2`, inspect the failing assertion in the diff, and restore expected telemetry/planning behavior.",
        )
    if any(k in text for k in ("g++", "clang", "cmake", "undefined reference", "syntaxerror", "compile")):
        return (
            "compiler-error",
            "Source compilation failed during offline C++/Python build.",
            "Inspect the compiler diagnostic lines above, fix the syntax/type/linker error, and re-run `make test-cpp`.",
        )
    return (
        "infra-flake",
        "Transient infrastructure or runner environment error interrupted the build.",
        "Check runner pod logs and PVC/registry health in high-side, then re-trigger the workflow.",
    )


def _query_ollama(event: BuildFailureEvent, ollama_url: str, model: str, timeout_s: float = 25.0) -> dict | None:
    """Query local air-gapped Ollama /api/generate for structured JSON RCA."""
    prompt = (
        "You are an air-gapped DevSecOps build triage assistant. "
        "Analyze the failed CI build and respond ONLY with a single JSON object containing keys: "
        '"category" (must be one of: dependency-drift, compiler-error, sim-test-regression, compliance-gate, infra-flake), '
        '"root_cause" (1-2 concise sentences grounded in the log), '
        '"remediation" (1-2 concrete actionable steps).\n\n'
        f"Repo: {event.repo}\n"
        f"Workflow: {event.workflow}\n"
        f"Failing Step: {event.failing_step}\n"
        f"Log Excerpt:\n{event.log_excerpt[:2000]}\n\n"
        f"Git Diff:\n{event.git_diff[:1000]}\n"
    )
    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "format": "json",
            "stream": False,
            "options": {"temperature": 0.1, "num_predict": 220},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{ollama_url.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            outer = json.loads(resp.read().decode("utf-8"))
        raw_text = str(outer.get("response", "")).strip()
        parsed = json.loads(raw_text)
        if not isinstance(parsed, dict):
            return None
        if parsed.get("category") not in VALID_CATEGORIES:
            return None
        if not parsed.get("root_cause") or not parsed.get("remediation"):
            return None
        return parsed
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return None


def format_markdown_comment(
    event: BuildFailureEvent,
    *,
    category: str,
    root_cause: str,
    failing_lines: list[str],
    remediation: str,
    owner: str,
    latency_ms: int,
    inference_backend: str,
) -> str:
    """Format a grounded Markdown RCA comment tagging the responsible engineer."""
    lines_block = "\n".join(failing_lines) if failing_lines else "(no error lines extracted)"
    return (
        f"### Air-Gapped Build Triage RCA (`{category}`)\n\n"
        f"- **Owner:** @{owner}\n"
        f"- **Repo / Commit:** `{event.repo}` @ `{event.commit_sha[:12]}`\n"
        f"- **Failing Step:** `{event.failing_step}`\n"
        f"- **Inference Backend:** `{inference_backend}` (`{latency_ms}ms`)\n\n"
        f"#### Root Cause\n{root_cause}\n\n"
        f"#### Key Failing Lines\n```text\n{lines_block}\n```\n\n"
        f"#### Suggested Remediation\n{remediation}\n"
    )


def analyze_failure(
    event: BuildFailureEvent,
    *,
    ollama_url: str | None = None,
    model: str = "llama3.1:8b",
    timeout_s: float = 25.0,
) -> TriageReport:
    """Analyze a failed CI build using local Ollama (with deterministic offline fallback)."""
    global _METRICS_LATENCY_MS_SUM, _METRICS_LATENCY_COUNT
    started = time.monotonic()

    owner = resolve_owner(event)
    failing_lines = extract_failing_lines(event.log_excerpt)

    llm_result = _query_ollama(event, ollama_url, model, timeout_s=timeout_s) if ollama_url else None
    if llm_result is not None:
        category = str(llm_result["category"])
        root_cause = str(llm_result["root_cause"]).strip()
        remediation = str(llm_result["remediation"]).strip()
        backend = f"ollama:{model}"
    else:
        category, root_cause, remediation = _heuristic_classify(event)
        backend = "heuristic-fallback"

    latency_ms = int((time.monotonic() - started) * 1000)
    _METRICS_BY_CATEGORY[category] += 1
    _METRICS_LATENCY_MS_SUM += latency_ms
    _METRICS_LATENCY_COUNT += 1

    comment = format_markdown_comment(
        event,
        category=category,
        root_cause=root_cause,
        failing_lines=failing_lines,
        remediation=remediation,
        owner=owner,
        latency_ms=latency_ms,
        inference_backend=backend,
    )
    return TriageReport(
        category=category,
        root_cause=root_cause,
        failing_lines=failing_lines,
        remediation=remediation,
        owner=owner,
        latency_ms=latency_ms,
        inference_backend=backend,
        markdown_comment=comment,
    )


def render_metrics() -> str:
    """Render Prometheus exposition metrics for triage-agent."""
    lines = [
        "# HELP triage_agent_analyses_total Total build-failure RCAs by category.",
        "# TYPE triage_agent_analyses_total counter",
    ]
    for cat in VALID_CATEGORIES:
        lines.append(f'triage_agent_analyses_total{{category="{cat}"}} {_METRICS_BY_CATEGORY.get(cat, 0)}')
    lines.extend(
        [
            "# HELP triage_agent_latency_ms_sum Cumulative time-to-RCA latency in ms.",
            "# TYPE triage_agent_latency_ms_sum counter",
            f"triage_agent_latency_ms_sum {_METRICS_LATENCY_MS_SUM}",
            "# HELP triage_agent_latency_ms_count Total build-failure RCAs timed.",
            "# TYPE triage_agent_latency_ms_count counter",
            f"triage_agent_latency_ms_count {_METRICS_LATENCY_COUNT}",
        ]
    )
    return "\n".join(lines) + "\n"
