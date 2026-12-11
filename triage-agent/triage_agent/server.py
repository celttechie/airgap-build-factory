"""Lightweight HTTP webhook server for High-Side Gitea Actions build-failure triage."""

from __future__ import annotations

import json
import urllib.request
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, HTTPServer

from .analyzer import analyze_failure, render_metrics
from .models import BuildFailureEvent


def post_gitea_comment(
    gitea_url: str,
    token: str,
    repo: str,
    issue_number: int,
    markdown_body: str,
) -> bool:
    """Post an RCA comment back to High-Side Gitea issue/PR when configured."""
    url = f"{gitea_url.rstrip('/')}/api/v1/repos/{repo}/issues/{issue_number}/comments"
    req = urllib.request.Request(
        url,
        data=json.dumps({"body": markdown_body}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"token {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return 200 <= resp.status < 300
    except OSError:
        return False


def make_handler(
    *,
    ollama_url: str | None = None,
    model: str = "llama3.1:8b",
    gitea_url: str | None = None,
    gitea_token: str | None = None,
) -> type[BaseHTTPRequestHandler]:
    class TriageHandler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok", "model": model})
                return
            if self.path == "/metrics":
                body = render_metrics().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/webhook/gitea":
                self._send_json(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            try:
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                event = BuildFailureEvent(
                    repo=str(data["repo"]),
                    commit_sha=str(data.get("commit_sha", "0000000")),
                    author=str(data.get("author", "unknown")),
                    workflow=str(data.get("workflow", "high-side-offline-ci")),
                    failing_step=str(data.get("failing_step", "unknown")),
                    log_excerpt=str(data.get("log_excerpt", "")),
                    git_diff=str(data.get("git_diff", "")),
                    codeowners=dict(data.get("codeowners", {}) or {}),
                    changed_files=list(data.get("changed_files", []) or []),
                    issue_number=data.get("issue_number"),
                )
            except (KeyError, ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": f"invalid payload: {exc}"})
                return

            report = analyze_failure(event, ollama_url=ollama_url, model=model)
            posted = False
            if gitea_url and gitea_token and event.issue_number is not None:
                posted = post_gitea_comment(
                    gitea_url,
                    gitea_token,
                    event.repo,
                    event.issue_number,
                    report.markdown_comment,
                )

            payload = asdict(report)
            payload["gitea_comment_posted"] = posted
            self._send_json(200, payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    return TriageHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    *,
    ollama_url: str | None = None,
    model: str = "llama3.1:8b",
    gitea_url: str | None = None,
    gitea_token: str | None = None,
) -> HTTPServer:
    handler = make_handler(
        ollama_url=ollama_url,
        model=model,
        gitea_url=gitea_url,
        gitea_token=gitea_token,
    )
    return HTTPServer((host, port), handler)
