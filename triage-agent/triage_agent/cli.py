"""CLI entrypoint for triage-agent."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from .analyzer import analyze_failure
from .models import BuildFailureEvent
from .server import create_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="triage-agent", description="Air-gapped local-LLM build triage agent.")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="Analyze a build failure JSON event.")
    a.add_argument("--event", type=Path, required=True, help="Path to JSON failure event.")
    a.add_argument("--ollama-url", default=os.environ.get("OLLAMA_URL"), help="Local Ollama base URL.")
    a.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "llama3.1:8b"), help="Local Ollama model.")
    a.add_argument("--json", action="store_true", dest="as_json", help="Output JSON instead of Markdown.")

    s = sub.add_parser("serve", help="Run the HTTP webhook & Prometheus metrics server.")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=8090)
    s.add_argument("--ollama-url", default=os.environ.get("OLLAMA_URL"))
    s.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "llama3.1:8b"))
    s.add_argument("--gitea-url", default=os.environ.get("GITEA_URL"))
    s.add_argument("--gitea-token", default=os.environ.get("GITEA_TOKEN"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "analyze":
        data = json.loads(args.event.read_text(encoding="utf-8"))
        event = BuildFailureEvent(**data)
        report = analyze_failure(event, ollama_url=args.ollama_url, model=args.model)
        if args.as_json:
            print(json.dumps(asdict(report), indent=2))
        else:
            print(report.markdown_comment)
        return 0
    if args.command == "serve":
        srv = create_server(
            host=args.host,
            port=args.port,
            ollama_url=args.ollama_url,
            model=args.model,
            gitea_url=args.gitea_url,
            gitea_token=args.gitea_token,
        )
        srv.serve_forever()
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
