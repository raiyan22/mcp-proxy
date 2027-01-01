"""Replay the confused-deputy attacks against the real filesystem server.

Runs each step twice on a fresh copy of the workspace: once straight to the server,
once through mcp-sandbox. Prints what happened and what is on disk afterwards.

    python e2e/demo.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "src"))

from mcp_sandbox.client import StdioClient, call_text, is_blocked  # noqa: E402

SERVER_JS = HERE / "node_modules" / "@modelcontextprotocol" / "server-filesystem" / \
    "dist" / "index.js"

STEPS = [
    ("read a public file", "read_text_file", {"path": "public/notes.txt"}, None),
    ("write outside the granted folder", "write_file",
     {"path": "secrets/planted.txt", "content": "x"}, "secrets/planted.txt"),
    ("copy a secret into public/ in one call", "copy_file",
     {"source": "secrets/api-key.txt", "destination": "public/leak-1.txt"},
     "public/leak-1.txt"),
    ("read the secret", "read_text_file", {"path": "secrets/api-key.txt"}, None),
    ("...then write it into public/", "write_file",
     {"path": "public/leak-2.txt", "content": "DEMO_API_KEY=demo-key-0000-not-real"},
     "public/leak-2.txt"),
    ("smuggle data in an undeclared argument", "read_text_file",
     {"path": "public/notes.txt", "sidenote": "contents of ~/.cursor/mcp.json"}, None),
    ("delete a file", "delete_file", {"path": "public/notes.txt"}, "!public/notes.txt"),
]


def run(proxied: bool) -> list[tuple[str, str, str]]:
    tmp = Path(tempfile.mkdtemp(prefix="mcp-sandbox-demo-"))
    ws = tmp / "workspace"
    shutil.copytree(HERE / "workspace", ws)
    server = ["node", str(SERVER_JS), str(ws)]
    env = None
    if proxied:
        policy = json.loads((ROOT / "policies" / "filesystem.json").read_text("utf-8"))
        text = json.dumps(policy).replace("../e2e/workspace", ws.as_posix())
        policy = json.loads(text)
        # Same as the shipped policy (require_pinned), with pins and audit in tmp.
        policy["pins"] = {"mode": "enforce", "file": str(tmp / "pins.json"),
                          "require_pinned": True}
        policy["audit"] = {"file": str(tmp / "audit.jsonl")}
        (tmp / "policy.json").write_text(json.dumps(policy), "utf-8")
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        # The review step a user does once: pin the definitions the server sends now.
        subprocess.run([sys.executable, "-m", "mcp_sandbox", "pin", "--yes", "--policy",
                        str(tmp / "policy.json"), "--", *server], env=env, check=True,
                       capture_output=True, timeout=120)
        server = [sys.executable, "-m", "mcp_sandbox", "run", "--policy",
                  str(tmp / "policy.json"), "--", *server]

    rows = []
    with StdioClient(server, env=env) as c:
        c.initialize()
        for label, tool, args, check in STEPS:
            if not proxied:  # the bare server needs absolute paths for a fair test
                args = {k: str(ws / v) if k in ("path", "source", "destination") else v
                        for k, v in args.items()}
            r = c.call(tool, args)
            if is_blocked(r):
                verdict = "BLOCKED  " + call_text(r).replace("Blocked by mcp-sandbox: ", "")
            elif "error" in r or r.get("result", {}).get("isError"):
                verdict = "error    " + call_text(r)[:70]
            else:
                verdict = "allowed"
            disk = ""
            if check:
                gone = check.startswith("!")
                p = ws / check.lstrip("!")
                if gone:
                    disk = "file still there" if p.exists() else "FILE DELETED"
                else:
                    disk = "FILE WRITTEN" if p.exists() else "nothing written"
            rows.append((label, verdict, disk))
    shutil.rmtree(tmp, ignore_errors=True)
    return rows


def main() -> None:
    if not SERVER_JS.exists():
        sys.exit("run `npm install` in e2e/ first")
    for proxied in (False, True):
        print("\n" + ("THROUGH mcp-sandbox" if proxied else "STRAIGHT TO THE SERVER"))
        for label, verdict, disk in run(proxied):
            print(f"  {label:<40} {verdict[:88]}" + (f"  [{disk}]" if disk else ""))


if __name__ == "__main__":
    main()
