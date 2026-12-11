"""Unit and integration tests for air-gapped triage-agent across all 3 injected failure modes."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from triage_agent.analyzer import analyze_failure, render_metrics
from triage_agent.models import BuildFailureEvent
from triage_agent.server import create_server

INJECTED_FAILURES = [
    (
        "dependency-drift",
        BuildFailureEvent(
            repo="mission/autonomy-nav",
            commit_sha="a1b2c3d4e5f67890",
            author="alice-dev",
            workflow="high-side-offline-ci",
            failing_step="Install offline Python dependencies",
            log_excerpt=(
                "PIP_NO_INDEX=1 pip install --find-links http://package-mirror.high-side.svc.cluster.local:8080/simple/\n"
                "ERROR: Could not find a version that satisfies the requirement scipy==1.14.1 (from requirements.txt)\n"
                "ERROR: No matching distribution found for scipy==1.14.1"
            ),
            changed_files=["workloads/autonomy-nav/python/requirements.txt"],
            codeowners={"workloads/autonomy-nav/python/": "@autonomy-py-lead"},
        ),
        "autonomy-py-lead",
    ),
    (
        "sim-test-regression",
        BuildFailureEvent(
            repo="mission/autonomy-nav",
            commit_sha="b2c3d4e5f6789012",
            author="bob-gnc",
            workflow="high-side-offline-ci",
            failing_step="Run offline HIL/SITL DIL simulation suite",
            log_excerpt=(
                "FAILED workloads/autonomy-nav/python/tests/test_hil_sim.py::test_dil_outage_and_lossless_ordered_replay\n"
                "AssertionError: Expected 8 buffered CoT frames replayed on reconnect, got 0"
            ),
            changed_files=["workloads/autonomy-nav/python/autonomy_nav/hil_sim.py"],
        ),
        "bob-gnc",
    ),
    (
        "compliance-gate",
        BuildFailureEvent(
            repo="mission/autonomy-nav",
            commit_sha="c3d4e5f678901234",
            author="carol-sec",
            workflow="high-side-deploy",
            failing_step="Admit workload into high-side",
            log_excerpt=(
                'Error from server: admission webhook "validate.kyverno.svc" denied the request: '
                "DISA STIG violation: high-side containers must set allowPrivilegeEscalation=false, "
                "readOnlyRootFilesystem=true, and drop ALL capabilities."
            ),
            changed_files=["infrastructure/high-side/deploy.yaml"],
        ),
        "carol-sec",
    ),
]


@pytest.mark.parametrize(("expected_category", "event", "expected_owner"), INJECTED_FAILURES)
def test_three_injected_failure_modes_offline(
    expected_category: str,
    event: BuildFailureEvent,
    expected_owner: str,
) -> None:
    report = analyze_failure(event, ollama_url=None)
    assert report.category == expected_category
    assert report.owner == expected_owner
    assert report.latency_ms < 30_000
    assert f"@{expected_owner}" in report.markdown_comment
    assert f"`{expected_category}`" in report.markdown_comment
    assert len(report.failing_lines) >= 1


def test_ollama_json_integration_and_malformed_fallback() -> None:
    responses = [
        json.dumps(
            {
                "response": json.dumps(
                    {
                        "category": "dependency-drift",
                        "root_cause": "scipy==1.14.1 is missing from the offline high-side wheelhouse mirror.",
                        "remediation": "Add scipy==1.14.1 on low-side, rebuild the signed CDS bundle, and re-ingest.",
                    }
                )
            }
        ),
        json.dumps({"response": "NOT VALID JSON"}),
    ]

    class FakeOllama(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = responses.pop(0).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), FakeOllama)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        event = INJECTED_FAILURES[0][1]
        rep_llm = analyze_failure(event, ollama_url=f"http://127.0.0.1:{port}", model="llama3.1:8b")
        assert rep_llm.inference_backend == "ollama:llama3.1:8b"
        assert rep_llm.category == "dependency-drift"
        assert "scipy==1.14.1" in rep_llm.root_cause

        # Malformed LLM output gracefully falls back to deterministic offline classifier
        rep_fb = analyze_failure(event, ollama_url=f"http://127.0.0.1:{port}", model="llama3.1:8b")
        assert rep_fb.inference_backend == "heuristic-fallback"
        assert rep_fb.category == "dependency-drift"
    finally:
        srv.shutdown()
        srv.server_close()


def test_webhook_server_endpoints() -> None:
    srv = create_server(host="127.0.0.1", port=0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode("utf-8"))["status"] == "ok"

        payload = {
            "repo": "mission/autonomy-nav",
            "commit_sha": "deadbeef1234",
            "author": "dev-1",
            "workflow": "high-side-offline-ci",
            "failing_step": "HIL test",
            "log_excerpt": "AssertionError: CoT replay mismatch",
        }
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook/gitea",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            assert resp.status == 200
            result = json.loads(resp.read().decode("utf-8"))
            assert result["category"] == "sim-test-regression"
            assert "@dev-1" in result["markdown_comment"]

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as resp:
            assert resp.status == 200
            metrics_text = resp.read().decode("utf-8")
            assert 'triage_agent_analyses_total{category="sim-test-regression"}' in metrics_text

        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/webhook/gitea",
            data=b"{bad-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(bad_req, timeout=3)
        assert exc_info.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()

    assert "triage_agent_latency_ms_count" in render_metrics()
