"""Append-only JSONL audit log of every decision the proxy makes."""

from __future__ import annotations

import hashlib
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional, TextIO


def _fingerprint(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


class AuditLog:
    def __init__(self, path: Optional[Path] = None, log_args: bool = False,
                 echo: Optional[TextIO] = None) -> None:
        self.log_args = log_args
        self.echo = echo
        self._lock = threading.Lock()
        self._fh = open(path, "a", encoding="utf-8") if path else None
        self.events: list[dict] = []  # kept in memory too, for tests and summaries

    def record(self, event: str, *, decision: str, reason: str = "",
               tool: Optional[str] = None, msg_id: Any = None,
               args: Any = None, **extra: Any) -> dict:
        entry: dict = {"ts": round(time.time(), 3), "event": event, "decision": decision}
        if tool is not None:
            entry["tool"] = tool
        if msg_id is not None:
            entry["id"] = msg_id
        if reason:
            entry["reason"] = reason
        if args is not None:
            # Arguments may contain secrets: keep only keys and a fingerprint by default.
            if self.log_args:
                entry["args"] = args
            elif isinstance(args, dict):
                entry["arg_keys"] = sorted(args)
                entry["args_sha256"] = _fingerprint(args)
        entry.update(extra)
        line = json.dumps(entry, ensure_ascii=False, default=str)
        with self._lock:
            self.events.append(entry)
            if self._fh:
                self._fh.write(line + "\n")
                self._fh.flush()
            if self.echo and decision != "allow":
                print(f"[mcp-sandbox] {decision}: {event}"
                      f"{' ' + tool if tool else ''} - {reason}", file=self.echo)
        return entry

    def close(self) -> None:
        with self._lock:
            if self._fh:
                self._fh.close()
                self._fh = None


def stderr_log(**kw) -> AuditLog:
    return AuditLog(echo=sys.stderr, **kw)
