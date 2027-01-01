import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
FS_SERVER = ROOT / "e2e" / "node_modules" / "@modelcontextprotocol" / \
    "server-filesystem" / "dist" / "index.js"

needs_node_server = pytest.mark.skipif(
    shutil.which("node") is None or not FS_SERVER.exists(),
    reason="run `npm install` in e2e/ to get the real filesystem server",
)


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture
def real_tools():
    """The real tools/list of @modelcontextprotocol/server-filesystem 2.6.0."""
    return load_fixture("server-filesystem-2.6.0.tools.json")["tools"]


@pytest.fixture
def poisoned():
    return load_fixture("invariant_poisoned_tools.json")


@pytest.fixture
def workspace(tmp_path):
    """A fresh copy of the demo workspace (public/ + secrets/) per test."""
    ws = tmp_path / "workspace"
    shutil.copytree(ROOT / "e2e" / "workspace", ws)
    (ws / "public" / "deploy.pem").write_text("-----BEGIN FAKE KEY-----\n", "utf-8")
    return ws


def fs_policy(ws: Path, **overrides) -> dict:
    """The shipped filesystem policy, re-pointed at a temporary workspace."""
    raw = (ROOT / "policies" / "filesystem.json").read_text(encoding="utf-8")
    raw = raw.replace("../e2e/workspace", ws.as_posix())
    policy = json.loads(raw)
    policy["pins"] = {"mode": "enforce", "file": str(ws.parent / "pins.json")}
    policy["audit"] = {"file": str(ws.parent / "audit.jsonl"), "log_args": False}
    policy.update(overrides)
    return policy


def write_policy(tmp_path: Path, policy: dict) -> Path:
    p = tmp_path / "policy.json"
    p.write_text(json.dumps(policy), encoding="utf-8")
    return p


def proxy_cmd(policy_path: Path, server: list[str]) -> list[str]:
    return [sys.executable, "-m", "mcp_sandbox", "run", "--policy", str(policy_path),
            "--", *server]


def fs_server_cmd(ws: Path) -> list[str]:
    return ["node", str(FS_SERVER), str(ws)]


def proxy_env() -> dict:
    """Environment for proxy subprocesses: import the package from src/."""
    import os

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    return env
