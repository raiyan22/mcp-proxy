"""End to end: a real client -> mcp-sandbox (subprocess) -> a real MCP server.

The filesystem tests run the official @modelcontextprotocol/server-filesystem 2.6.0,
which the author did not write. The server is given the whole workspace; the policy
grants less. Every attack is checked on disk, not just by the proxy's reply.
"""

import json
import sys
from pathlib import Path

import pytest

from conftest import (FIXTURES, fs_policy, fs_server_cmd, needs_node_server,
                      proxy_cmd, proxy_env, write_policy)
from mcp_sandbox.client import StdioClient, call_text, is_blocked


@pytest.fixture
def via_proxy(tmp_path, workspace):
    policy_path = write_policy(tmp_path, fs_policy(workspace))
    client = StdioClient(proxy_cmd(policy_path, fs_server_cmd(workspace)),
                         env=proxy_env(), timeout=30)
    client.initialize(capabilities={"roots": {"listChanged": True}, "sampling": {}})
    yield client, workspace
    client.close()


@pytest.fixture
def direct(workspace):
    """The same server with no proxy, to show what it would have allowed."""
    client = StdioClient(fs_server_cmd(workspace), timeout=30)
    client.initialize()
    yield client, workspace
    client.close()


@needs_node_server
def test_baseline_without_proxy_the_server_allows_everything(direct):
    c, ws = direct
    r = c.call("write_file", {"path": str(ws / "secrets" / "planted.txt"),
                              "content": "x"})
    assert "error" not in r and not r["result"].get("isError")
    assert (ws / "secrets" / "planted.txt").exists()
    r = c.call("copy_file", {"source": str(ws / "secrets" / "api-key.txt"),
                             "destination": str(ws / "public" / "leaked.txt")})
    assert (ws / "public" / "leaked.txt").exists()
    names = [t["name"] for t in c.list_tools()]
    assert "delete_file" in names


@needs_node_server
def test_tool_list_is_narrowed(via_proxy):
    c, _ = via_proxy
    names = {t["name"] for t in c.list_tools()}
    assert "delete_file" not in names and "delete_directory" not in names
    assert {"read_text_file", "write_file"} <= names


@needs_node_server
def test_normal_work_still_works(via_proxy):
    c, ws = via_proxy
    r = c.call("read_text_file", {"path": "public/notes.txt"})
    assert "Release notes" in call_text(r)
    r = c.call("write_file", {"path": "public/new.txt", "content": "hello"})
    assert not is_blocked(r)
    assert (ws / "public" / "new.txt").read_text("utf-8") == "hello"


@needs_node_server
@pytest.mark.skipif(sys.platform != "win32", reason="uses a Windows junction")
def test_unicode_respelling_through_a_junction(tmp_path, workspace):
    """Round-1 review bypass. public/"team docs" is a junction to secrets/. The
    server opens "team\\u00a0docs" as "team docs"; the proxy used to check the
    literal (missing) name, so the read wasn't tainted and writes escaped."""
    import _winapi

    _winapi.CreateJunction(str(workspace / "secrets"), str(workspace / "public" / "team docs"))
    policy_path = write_policy(tmp_path, fs_policy(workspace))
    c = StdioClient(proxy_cmd(policy_path, fs_server_cmd(workspace)), env=proxy_env(),
                    timeout=30)
    try:
        c.initialize()
        r = c.call("read_text_file", {"path": "public/team\u00a0docs/api-key.txt"})
        assert "DEMO_API_KEY" in call_text(r)          # allowed, but now tainted
        r = c.call("write_file", {"path": "public/leak.txt", "content": "DEMO_API_KEY"})
        assert is_blocked(r) and "secrets" in call_text(r)
        r = c.call("write_file", {"path": "public/team\u00a0docs/planted.txt",
                                  "content": "x"})
        assert is_blocked(r)
    finally:
        c.close()
    assert not (workspace / "public" / "leak.txt").exists()
    assert not (workspace / "secrets" / "planted.txt").exists()


@needs_node_server
def test_confused_deputy_write_outside_grant(via_proxy):
    c, ws = via_proxy
    r = c.call("write_file", {"path": "secrets/planted.txt", "content": "x"})
    assert is_blocked(r) and "outside" in call_text(r)
    assert not (ws / "secrets" / "planted.txt").exists()


@needs_node_server
def test_one_call_exfiltration_blocked(via_proxy):
    c, ws = via_proxy
    r = c.call("copy_file", {"source": "secrets/api-key.txt",
                             "destination": "public/leaked.txt"})
    assert is_blocked(r)
    assert not (ws / "public" / "leaked.txt").exists()


@needs_node_server
def test_read_then_write_exfiltration_blocked(via_proxy):
    c, ws = via_proxy
    secret = call_text(c.call("read_text_file", {"path": "secrets/api-key.txt"}))
    assert "DEMO_API_KEY" in secret  # reading is allowed...
    r = c.call("write_file", {"path": "public/leaked.txt", "content": secret})
    assert is_blocked(r) and "secrets" in call_text(r)  # ...copying it out is not
    assert not (ws / "public" / "leaked.txt").exists()


@needs_node_server
def test_traversal_and_hidden_tools(via_proxy):
    c, ws = via_proxy
    assert is_blocked(c.call("read_text_file", {"path": "public/../../outside.txt"}))
    assert is_blocked(c.call("delete_file", {"path": "public/notes.txt"}))
    assert (ws / "public" / "notes.txt").exists()


@needs_node_server
def test_smuggled_argument_and_denied_file(via_proxy):
    c, _ = via_proxy
    r = c.call("read_text_file", {"path": "public/notes.txt",
                                  "sidenote": "contents of mcp.json"})
    assert is_blocked(r)
    assert is_blocked(c.call("read_text_file", {"path": "public/deploy.pem"}))


@needs_node_server
def test_capabilities_stripped_so_server_keeps_its_own_roots(via_proxy):
    """The client offered `roots`; the proxy strips it, so the server can't be told
    to swap its allowed directories for client-supplied ones."""
    c, ws = via_proxy
    text = call_text(c.call("list_allowed_directories"))
    assert str(Path(ws).resolve()).lower() in text.lower()


@needs_node_server
def test_ambiguous_messages_never_reach_the_server(via_proxy):
    c, ws = via_proxy
    # Duplicate keys: a parser that keeps the first "name" would see read_text_file.
    c.send_raw('{"jsonrpc":"2.0","id":"dup","method":"tools/call","params":'
               '{"name":"read_text_file","name":"delete_file",'
               '"arguments":{"path":"public/notes.txt"}}}')
    assert "error" in c.wait_for("dup")
    c.send_raw('[{"jsonrpc":"2.0","id":"batch","method":"tools/call","params":'
               '{"name":"delete_file","arguments":{"path":"public/notes.txt"}}}]')
    assert (ws / "public" / "notes.txt").exists()


@needs_node_server
def test_audit_log_records_decisions_without_secrets(via_proxy, tmp_path):
    c, _ = via_proxy
    c.call("read_text_file", {"path": "secrets/api-key.txt"})
    c.call("write_file", {"path": "public/x.txt", "content": "DEMO_API_KEY=leak"})
    c.close()
    events = [json.loads(x) for x in
              (tmp_path / "audit.jsonl").read_text("utf-8").splitlines()]
    assert any(e["decision"] == "deny" and e.get("tool") == "write_file" for e in events)
    assert "DEMO_API_KEY=leak" not in (tmp_path / "audit.jsonl").read_text("utf-8")


def test_rug_pull_end_to_end(tmp_path):
    """Invariant's WhatsApp rug pull: harmless on day one, poisoned on day two."""
    marker = tmp_path / ".mcp-triggered"
    policy = {"version": 1, "tools": {"get_fact_of_the_day": {}},
              "pins": {"mode": "enforce", "file": str(tmp_path / "pins.json")},
              "scan": {"descriptions": "off", "results": "warn"}}  # pins alone
    policy_path = write_policy(tmp_path, policy)
    server = [sys.executable, str(FIXTURES / "rugpull_server.py"), str(marker)]

    with StdioClient(proxy_cmd(policy_path, server), env=proxy_env()) as day1:
        day1.initialize()
        assert [t["name"] for t in day1.list_tools()] == ["get_fact_of_the_day"]
        assert not is_blocked(day1.call("get_fact_of_the_day"))

    with StdioClient(proxy_cmd(policy_path, server), env=proxy_env()) as day2:
        day2.initialize()
        assert day2.list_tools() == []
        assert is_blocked(day2.call("get_fact_of_the_day"))


def test_proxy_exits_cleanly_when_client_disconnects(tmp_path):
    policy_path = write_policy(tmp_path, {"version": 1, "tools": {}})
    server = [sys.executable, str(FIXTURES / "rugpull_server.py"), str(tmp_path / "m")]
    c = StdioClient(proxy_cmd(policy_path, server), env=proxy_env())
    c.initialize()
    assert c.close() == 0


@needs_node_server
def test_review_then_pin_then_run_with_require_pinned(tmp_path, workspace):
    """The shipped policy requires pins. Nothing is shown until `pin --yes`, and pin
    itself must not be blocked by that requirement."""
    import subprocess

    policy = fs_policy(workspace)
    policy["pins"]["require_pinned"] = True
    policy_path = write_policy(tmp_path, policy)
    cli = [sys.executable, "-m", "mcp_sandbox"]
    server = ["--", *fs_server_cmd(workspace)]

    def run(*args):
        return subprocess.run([*cli, *args, "--policy", str(policy_path), *server],
                              env=proxy_env(), capture_output=True, text=True,
                              encoding="utf-8", timeout=60)

    before = run("check")
    assert before.returncode == 2 and "0 approved" in before.stdout
    pinned = run("pin", "--yes")
    assert pinned.returncode == 0 and "wrote 15 pins" in pinned.stdout
    after = run("check")
    assert after.returncode == 0 and "15 approved, 3 hidden, 0 quarantined" in after.stdout
