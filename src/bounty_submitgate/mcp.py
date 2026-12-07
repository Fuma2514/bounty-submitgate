"""Minimal MCP server over stdio (JSON-RPC 2.0), standard library only.

Implements initialize, ping, tools/list and tools/call so Claude Code /
Cursor / any MCP client can run the same checks as the CLI.
"""
from __future__ import annotations

import json
import sys

from . import __version__
from .core import (check_address, check_attachments, expected_value,
                   lookup_mx, run_gate)

TOOLS = [
    {
        "name": "check_mx",
        "description": "Check a domain/email actually accepts mail (MX via "
                       "DNS-over-HTTPS). Call before emailing a report.",
        "inputSchema": {"type": "object", "properties": {
            "target": {"type": "string"}}, "required": ["target"]},
    },
    {
        "name": "check_attachments",
        "description": "Check attachment filenames Gmail would block "
                       "(.js/.mjs/.exe/...). Returns blocked list.",
        "inputSchema": {"type": "object", "properties": {
            "files": {"type": "array", "items": {"type": "string"}}},
            "required": ["files"]},
    },
    {
        "name": "expected_value",
        "description": "EV of a hunt: reward x P(valid) x (1-P(duplicate)) "
                       "- fee, with $/hour and HUNT/MAYBE/SKIP verdict.",
        "inputSchema": {"type": "object", "properties": {
            "reward": {"type": "number"}, "probability": {"type": "number"},
            "hours": {"type": "number"},
            "duplicate_risk": {"type": "number"},
            "fee": {"type": "number"}},
            "required": ["reward", "probability", "hours"]},
    },
    {
        "name": "check_address",
        "description": "Warn if a submission address looks guessed rather "
                       "than read from an official program page.",
        "inputSchema": {"type": "object", "properties": {
            "email": {"type": "string"},
            "source": {"type": "string",
                       "enum": ["official", "guessed", "unknown"]},
            "official_domain": {"type": "string"}},
            "required": ["email"]},
    },
    {
        "name": "run_gate",
        "description": "Run all pre-submission checks at once and return "
                       "CLEAR / CAUTION / BLOCKED.",
        "inputSchema": {"type": "object", "properties": {
            "email": {"type": "string"},
            "source": {"type": "string",
                       "enum": ["official", "guessed", "unknown"]},
            "official_domain": {"type": "string"},
            "attachments": {"type": "array", "items": {"type": "string"}},
            "offline": {"type": "boolean"}},
            "required": ["email"]},
    },
]


def call_tool(name: str, args: dict) -> dict:
    if name == "check_mx":
        return lookup_mx(args["target"]).to_dict()
    if name == "check_attachments":
        return check_attachments(list(args.get("files", []))).to_dict()
    if name == "expected_value":
        return expected_value(float(args["reward"]), float(args["probability"]),
                              float(args["hours"]),
                              float(args.get("duplicate_risk", 0.0)),
                              float(args.get("fee", 0.0)))
    if name == "check_address":
        return check_address(args["email"], args.get("source", "unknown"),
                             args.get("official_domain")).to_dict()
    if name == "run_gate":
        return run_gate(args["email"], args.get("source", "unknown"),
                        args.get("official_domain"),
                        list(args.get("attachments", [])),
                        offline=bool(args.get("offline", False)))
    raise ValueError(f"unknown tool: {name}")


def handle(msg: dict) -> dict | None:
    method = msg.get("method", "")
    msg_id = msg.get("id")
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "bounty-submitgate", "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = msg.get("params", {})
        try:
            out = call_tool(params.get("name", ""), params.get("arguments", {}))
            result = {"content": [{"type": "text",
                                   "text": json.dumps(out, indent=2)}],
                      "isError": False}
        except Exception as exc:
            result = {"content": [{"type": "text", "text": f"error: {exc}"}],
                      "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def serve(stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0
