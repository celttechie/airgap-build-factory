"""Data models for build failure events and structured RCA reports."""

from __future__ import annotations

from dataclasses import dataclass, field

VALID_CATEGORIES = (
    "dependency-drift",
    "compiler-error",
    "sim-test-regression",
    "compliance-gate",
    "infra-flake",
)


@dataclass(frozen=True)
class BuildFailureEvent:
    repo: str
    commit_sha: str
    author: str
    workflow: str
    failing_step: str
    log_excerpt: str
    git_diff: str = ""
    codeowners: dict[str, str] = field(default_factory=dict)
    changed_files: list[str] = field(default_factory=list)
    issue_number: int | None = None


@dataclass(frozen=True)
class TriageReport:
    category: str
    root_cause: str
    failing_lines: list[str]
    remediation: str
    owner: str
    latency_ms: int
    inference_backend: str  # "ollama:<model>" | "heuristic-fallback"
    markdown_comment: str
