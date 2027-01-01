"""mcp-sandbox command line.

  mcp-sandbox run   --policy P -- <server command...>   act as the proxy (stdio)
  mcp-sandbox check --policy P -- <server command...>   show what the policy allows
  mcp-sandbox pin   --policy P [--yes] -- <server...>   approve current definitions

Exit codes: 0 ok · 1 policy/usage error · 2 check found quarantined tools
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .audit import AuditLog
from .client import StdioClient
from .guard import Guard
from .pins import PinStore
from .policy import PolicyError, load_policy, resolve_from_policy
from .proxy import Proxy


def _server_cmd(args: argparse.Namespace) -> list[str]:
    cmd = list(args.server)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise SystemExit("error: give the MCP server command after --")
    return cmd


def _pin_path(policy) -> Path | None:
    return Path(resolve_from_policy(policy, policy.pins.file)) if policy.pins.file else None


def cmd_run(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    audit_path = resolve_from_policy(policy, policy.audit.file) if policy.audit.file else None
    audit = AuditLog(Path(audit_path) if audit_path else None,
                     log_args=policy.audit.log_args,
                     echo=sys.stderr if args.verbose else None)
    guard = Guard(policy, audit)
    return Proxy(guard, _server_cmd(args)).run()


def _fetch_tools(cmd: list[str]) -> tuple[dict, list[dict]]:
    with StdioClient(cmd) as c:
        init = c.initialize()
        return init.get("result", {}), c.list_tools()


def _table(rows: list[dict]) -> str:
    width = max([len(r["name"]) for r in rows] + [4])
    out = [f"{'TOOL'.ljust(width)}  STATUS       REASON"]
    for r in rows:
        out.append(f"{r['name'].ljust(width)}  {r['status'].ljust(11)}  {r['reason']}")
    return "\n".join(out)


def cmd_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    pin_path = _pin_path(policy)
    stored = PinStore(pin_path)
    pins = PinStore(None)  # judge against stored pins, never write while checking
    pins.pins = dict(stored.pins)
    guard = Guard(policy, AuditLog(), pins)
    info, tools = _fetch_tools(_server_cmd(args))
    server = info.get("serverInfo", {})
    print(f"server: {server.get('name', '?')} {server.get('version', '')}  "
          f"({len(tools)} tools)")
    rows = guard.review(tools)
    print(_table(rows))
    counts = {s: sum(r["status"] == s for r in rows)
              for s in ("approved", "hidden", "quarantined")}
    print(f"\n{counts['approved']} approved, {counts['hidden']} hidden, "
          f"{counts['quarantined']} quarantined")
    return 2 if counts["quarantined"] else 0


def cmd_pin(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    pin_path = _pin_path(policy)
    if not pin_path:
        print("error: the policy has no pins.file to write to", file=sys.stderr)
        return 1
    stored = PinStore(pin_path)
    # Judge with no pins at all and without require_pinned (which would quarantine
    # everything here), so whatever passes the other checks is pinnable.
    judging = policy.model_copy(update={
        "pins": policy.pins.model_copy(update={"require_pinned": False})})
    guard = Guard(judging, AuditLog(), PinStore(None))
    info, tools = _fetch_tools(_server_cmd(args))
    rows = guard.review(tools)
    new = {r["name"]: r["digest"] for r in rows if r["status"] == "approved"}

    changes = []
    for name, digest in sorted(new.items()):
        old = stored.get(name)
        if old is None:
            changes.append(f"  + {name}  {digest[:23]}...")
        elif old != digest:
            changes.append(f"  ~ {name}  {old[:23]}... -> {digest[:23]}...")
    for name in sorted(set(stored.pins) - set(new)):
        changes.append(f"  - {name}  (no longer approvable)")
    blocked = [r for r in rows if r["status"] == "quarantined"]
    for r in blocked:
        print(f"not pinnable: {r['name']}: {r['reason']}")
    if not changes:
        print("pins are up to date")
        return 0
    print("changes:\n" + "\n".join(changes))
    if not args.yes:
        print("\nre-run with --yes to write these pins", file=sys.stderr)
        return 0
    stored.replace_all(new)
    print(f"wrote {len(new)} pins to {pin_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp-sandbox", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, func, help_ in (("run", cmd_run, "run as a stdio proxy"),
                              ("check", cmd_check, "show what the policy allows"),
                              ("pin", cmd_pin, "approve the current tool definitions")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("--policy", required=True)
        if name == "run":
            s.add_argument("-v", "--verbose", action="store_true",
                           help="print blocked/quarantined events to stderr")
        if name == "pin":
            s.add_argument("--yes", action="store_true", help="write the pins")
        s.add_argument("server", nargs=argparse.REMAINDER,
                       help="-- followed by the MCP server command")
        s.set_defaults(func=func)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
