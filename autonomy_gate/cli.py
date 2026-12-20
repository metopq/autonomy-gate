"""CLI for autonomy-gate."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from autonomy_gate.core import evaluate_action_log, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="autonomy-gate", description="Risk-tiered autonomy policy evaluator for AI agents.")
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("evaluate", help="Evaluate an agent actions JSON array.")
    e.add_argument("actions_json")
    e.add_argument("--secret", default=None)
    e.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")

    args = p.parse_args(argv)
    actions = json.loads(Path(args.actions_json).read_text(encoding="utf-8"))
    rep = evaluate_action_log(actions, hmac_secret=args.secret)
    if args.format == "sarif":
        print(to_sarif(rep, artifact_uri=args.actions_json))
    elif args.format == "json":
        print(json.dumps(rep, indent=2))
    else:
        print(to_markdown(rep))
    return 1 if rep["blocked"] else 0


if __name__ == "__main__":
    sys.exit(main())
