"""CLI for bounty-submitgate. Exit codes: 0 pass, 2 blocked/warning gate."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import (check_address, check_attachments, expected_value,
                   lookup_mx, run_gate)


def _print_check(c) -> None:
    icon = {"PASS": "PASS", "WARN": "WARN", "BLOCK": "BLOCK", "SKIP": "SKIP"}[c.status]
    print(f"[{icon}] {c.name}: {c.detail}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bounty-submitgate",
        description="Pre-submission gate for bug bounty reports: MX check, "
                    "Gmail attachment check, guessed-address warning, EV math.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    m = sub.add_parser("mx", help="check a domain/email accepts mail (DNS-over-HTTPS)")
    m.add_argument("target", help="domain or email, e.g. security@example.com")
    m.add_argument("--json", action="store_true")

    a = sub.add_parser("attachments", help="check files Gmail would block")
    a.add_argument("files", nargs="+")
    a.add_argument("--json", action="store_true")

    e = sub.add_parser("ev", help="expected value of a hunt: reward x probability / hours")
    e.add_argument("--reward", type=float, required=True, help="expected payout in USD")
    e.add_argument("--prob", type=float, required=True,
                   help="P(valid and paid), 0-1, e.g. 0.35")
    e.add_argument("--hours", type=float, required=True, help="hours you will spend")
    e.add_argument("--dup-risk", type=float, default=0.0, help="P(duplicate), 0-1")
    e.add_argument("--fee", type=float, default=0.0, help="submission fee in USD")
    e.add_argument("--json", action="store_true")

    d = sub.add_parser("address", help="warn if a submission address looks guessed")
    d.add_argument("email")
    d.add_argument("--source", choices=["official", "guessed", "unknown"],
                   default="unknown",
                   help="where you found it: official page/SECURITY.md, or guessed")
    d.add_argument("--official-domain", default=None)
    d.add_argument("--json", action="store_true")

    g = sub.add_parser("gate", help="run every check before you hit send")
    g.add_argument("--email", required=True)
    g.add_argument("--source", choices=["official", "guessed", "unknown"],
                   default="unknown")
    g.add_argument("--official-domain", default=None)
    g.add_argument("--attach", action="append", default=[], metavar="FILE")
    g.add_argument("--offline", action="store_true", help="skip the MX lookup")
    g.add_argument("--json", action="store_true")

    sub.add_parser("mcp", help="run as an MCP server over stdio (JSON-RPC)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "mcp":
        from .mcp import serve
        return serve()

    if args.command == "mx":
        c = lookup_mx(args.target)
        print(json.dumps(c.to_dict(), indent=2) if args.json else
              f"[{c.status}] {c.detail}")
        return 0 if c.status == "PASS" else 2

    if args.command == "attachments":
        c = check_attachments(args.files)
        print(json.dumps(c.to_dict(), indent=2) if args.json else
              f"[{c.status}] {c.detail}")
        return 0 if c.status == "PASS" else 2

    if args.command == "ev":
        try:
            r = expected_value(args.reward, args.prob, args.hours,
                               args.dup_risk, args.fee)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print(f"EV ${r['expected_value']:,.2f}  "
                  f"(${r['reward']:,.0f} x {r['probability']:.0%} valid"
                  f" x {1 - r['duplicate_risk']:.0%} not-duplicate"
                  f" - ${r['fee']:,.0f} fee)")
            print(f"${r['per_hour']:,.2f}/hour over {r['hours']:g}h  ->  {r['verdict']}")
            print("thresholds: HUNT >= $25/h, MAYBE >= $8/h, else SKIP")
        return 0

    if args.command == "address":
        c = check_address(args.email, args.source, args.official_domain)
        print(json.dumps(c.to_dict(), indent=2) if args.json else
              f"[{c.status}] {c.detail}")
        return 0 if c.status == "PASS" else 2

    if args.command == "gate":
        result = run_gate(args.email, args.source, args.official_domain,
                          args.attach, offline=args.offline)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for c in result["checks"]:
                print(f"[{c['status']}] {c['name']}: {c['detail']}")
            print(f"VERDICT: {result['verdict']}")
        return 0 if result["verdict"].startswith("CLEAR") else 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
