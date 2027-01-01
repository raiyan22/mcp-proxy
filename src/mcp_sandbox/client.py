"""Minimal MCP stdio client, used by `check`, `pin` and the end-to-end tests."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from typing import Any, Optional

from .proxy import resolve_command

PROTOCOL_VERSION = "2025-06-18"


class StdioClient:
    def __init__(self, cmd: list[str], timeout: float = 30.0,
                 env: Optional[dict] = None, cwd: Optional[str] = None) -> None:
        self.proc = subprocess.Popen(
            resolve_command(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, env=env, cwd=cwd)
        self.timeout = timeout
        self._next = 0
        self._responses: dict[Any, "queue.Queue[dict]"] = {}
        self._lock = threading.Lock()
        self.notifications: list[dict] = []
        self.server_requests: list[dict] = []
        self.stderr_lines: list[str] = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout
        for raw in iter(self.proc.stdout.readline, b""):
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if "method" in msg:
                (self.server_requests if "id" in msg else self.notifications).append(msg)
                continue
            with self._lock:
                q = self._responses.setdefault(msg.get("id"), queue.Queue())
            q.put(msg)

    def _read_err(self) -> None:
        assert self.proc.stderr
        for raw in iter(self.proc.stderr.readline, b""):
            self.stderr_lines.append(raw.decode("utf-8", "replace").rstrip())

    def send_raw(self, line: str | bytes) -> None:
        assert self.proc.stdin
        data = line.encode("utf-8") if isinstance(line, str) else line
        self.proc.stdin.write(data.rstrip(b"\n") + b"\n")
        self.proc.stdin.flush()

    def notify(self, method: str, params: Optional[dict] = None) -> None:
        msg: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send_raw(json.dumps(msg))

    def request(self, method: str, params: Optional[dict] = None,
                msg_id: Any = None) -> dict:
        with self._lock:
            if msg_id is None:
                self._next += 1
                msg_id = self._next
            q = self._responses.setdefault(msg_id, queue.Queue())
        msg: dict = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send_raw(json.dumps(msg))
        return self.wait_for(msg_id, q)

    def wait_for(self, msg_id: Any, q: "Optional[queue.Queue[dict]]" = None) -> dict:
        if q is None:
            with self._lock:
                q = self._responses.setdefault(msg_id, queue.Queue())
        try:
            return q.get(timeout=self.timeout)
        except queue.Empty:
            raise TimeoutError(f"no response to id {msg_id!r} within {self.timeout}s; "
                               f"stderr: {' | '.join(self.stderr_lines[-5:])}") from None

    def initialize(self, capabilities: Optional[dict] = None) -> dict:
        res = self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": capabilities or {},
            "clientInfo": {"name": "mcp-sandbox-client", "version": "0.1"},
        })
        self.notify("notifications/initialized")
        return res

    def list_tools(self) -> list[dict]:
        res = self.request("tools/list")
        return res.get("result", {}).get("tools", [])

    def call(self, name: str, arguments: Optional[dict] = None) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> int:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            return self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait()

    def __enter__(self) -> "StdioClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def call_text(response: dict) -> str:
    """The text of a tools/call result (or the error message)."""
    if "error" in response:
        return f"[error {response['error'].get('code')}] {response['error'].get('message')}"
    parts = [c.get("text", "") for c in response.get("result", {}).get("content", [])
             if isinstance(c, dict) and c.get("type") == "text"]
    return "\n".join(parts)


def is_blocked(response: dict) -> bool:
    if "error" in response:
        return True
    res = response.get("result", {})
    return bool(res.get("isError")) and call_text(response).startswith("Blocked by mcp-sandbox")
