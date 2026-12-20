"""Zero-dependency stdio MCP server exposing autonomy-gate evaluation."""
from __future__ import annotations
import json
import sys
from typing import Any
from autonomy_gate.core import evaluate_action_log


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "autonomy-gate", "version": "1.0.0"}, "capabilities": {"tools": {}}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "evaluate_actions", "description": "Classify proposed agent actions into AUTO_ALLOW, SANDBOX_ONLY, HUMAN_APPROVE, or HARD_DENY."},
        ]}}
    if method == "tools/call":
        args = req.get("params", {}).get("arguments", {})
        rep = evaluate_action_log(args.get("actions", []))
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(rep)}]}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        sys.stdout.write(json.dumps(handle_request(json.loads(line))) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
