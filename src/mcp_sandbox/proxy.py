"""stdio relay: client <-> mcp-sandbox <-> real MCP server (child process).

The client starts `mcp-sandbox` as if it were the MCP server. The proxy starts the
real server as a child process and sits on both pipes. Each line is handed to the
Guard, and the actions it returns are written out. The two writers are locked, so
the proxy's own replies never interleave with forwarded traffic.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from typing import BinaryIO, Callable, Iterator, Optional

from . import jsonrpc as rpc
from .guard import Action, Guard


class Oversized(bytes):
    """The first few KB of a line that was over the size limit and was dropped."""


def read_lines(stream: BinaryIO, max_bytes: int) -> Iterator[bytes]:
    """Yield lines without the newline. An over-long line is drained and yields an
    Oversized holding its head, so one huge message can't exhaust memory or wedge
    the reader, and the request it answers can still be failed."""
    while True:
        line = stream.readline(max_bytes + 1)
        if not line:
            return
        if not line.endswith(b"\n") and len(line) > max_bytes:
            while True:  # discard the rest of the oversized line
                chunk = stream.readline(65536)
                if not chunk or chunk.endswith(b"\n"):
                    break
            yield Oversized(line[:4096])
            continue
        line = line.rstrip(b"\r\n")
        if line.strip():
            yield line


class _Writer:
    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.lock = threading.Lock()
        self.closed = False

    def send(self, msg: dict) -> None:
        data = (rpc.encode(msg) + "\n").encode("utf-8")
        with self.lock:
            if self.closed:
                return
            try:
                self.stream.write(data)
                self.stream.flush()
            except (BrokenPipeError, OSError, ValueError):
                self.closed = True

    def close(self) -> None:
        with self.lock:
            self.closed = True
            try:
                self.stream.close()
            except OSError:
                pass


def resolve_command(cmd: list[str]) -> list[str]:
    exe = shutil.which(cmd[0]) or cmd[0]
    return [exe, *cmd[1:]]


class Proxy:
    def __init__(self, guard: Guard, server_cmd: list[str],
                 client_in: Optional[BinaryIO] = None,
                 client_out: Optional[BinaryIO] = None,
                 stderr: Optional[BinaryIO] = None,
                 popen: Callable[..., subprocess.Popen] = subprocess.Popen) -> None:
        self.guard = guard
        self.server_cmd = resolve_command(server_cmd)
        self.client_in = client_in or sys.stdin.buffer
        self.client = _Writer(client_out or sys.stdout.buffer)
        self.err = stderr or sys.stderr.buffer
        self.popen = popen
        self.child: Optional[subprocess.Popen] = None
        self.server: Optional[_Writer] = None

    def _dispatch(self, actions: list[Action]) -> None:
        for a in actions:
            (self.server if a.to == "server" else self.client).send(a.msg)

    def _oversized(self, side: str) -> None:
        self.guard.audit.record(f"{side}_frame", decision="deny",
                                reason="line over the message size limit")

    def _pump_client(self) -> None:
        limit = self.guard.max_bytes
        try:
            for line in read_lines(self.client_in, limit):
                if isinstance(line, Oversized):
                    self._oversized("client")
                    self._dispatch(self.guard.oversized_from_client(bytes(line)))
                    continue
                self._dispatch(self.guard.from_client(line))
        finally:
            if self.server:
                self.server.close()  # client went away: let the server see EOF
            # Some servers ignore EOF on stdin. Give it a moment, then stop it.
            child = self.child
            if child is not None:
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.terminate()

    def _pump_server(self) -> None:
        assert self.child and self.child.stdout
        limit = self.guard.max_bytes
        for line in read_lines(self.child.stdout, limit):
            if isinstance(line, Oversized):
                self._oversized("server")
                self._dispatch(self.guard.oversized_from_server(bytes(line)))
                continue
            self._dispatch(self.guard.from_server(line))

    def _pump_stderr(self) -> None:
        assert self.child and self.child.stderr
        for chunk in iter(lambda: self.child.stderr.readline(65536), b""):
            try:
                self.err.write(chunk)
                self.err.flush()
            except (OSError, ValueError):
                return

    def run(self) -> int:
        self.child = self.popen(self.server_cmd, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                bufsize=0)
        assert self.child.stdin
        self.server = _Writer(self.child.stdin)
        threads = [threading.Thread(target=self._pump_client, daemon=True),
                   threading.Thread(target=self._pump_stderr, daemon=True)]
        for t in threads:
            t.start()
        try:
            self._pump_server()  # main thread: ends when the server's stdout closes
        finally:
            self.client.close()
            try:
                code = self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                code = self.child.wait()
            self.guard.audit.close()
        return code
