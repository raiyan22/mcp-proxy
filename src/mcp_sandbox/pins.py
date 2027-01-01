"""Tool-definition pinning (rug-pull detection).

A server can present a harmless tool, get approved, and later swap the description
or schema for a poisoned one. Every field that reaches the model is hashed; once a
tool is pinned, a different hash means the definition changed and the tool is
quarantined until a person re-approves it with `mcp-sandbox pin`.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Optional

def tool_hash(tool: dict) -> str:
    """Hash of the whole definition. Any field can reach the model through some
    client (annotations, _meta, icons...), so any change counts as a change."""
    blob = json.dumps(tool, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


class PinStore:
    """name -> hash, optionally persisted as JSON. Thread-safe."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.pins: dict[str, str] = {}
        if path and path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
                raise ValueError(f"{path}: not a pin file")
            self.pins = {str(k): str(v) for k, v in data["tools"].items()}

    def get(self, name: str) -> Optional[str]:
        with self._lock:
            return self.pins.get(name)

    def set(self, name: str, digest: str) -> None:
        with self._lock:
            self.pins[name] = digest
            self._save()

    def replace_all(self, pins: dict[str, str]) -> None:
        with self._lock:
            self.pins = dict(pins)
            self._save()

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps({"version": 1, "tools": dict(sorted(self.pins.items()))},
                          indent=2)
        # Atomic replace, so a crash can't leave a half-written pin file.
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".pins-")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(body)
        os.replace(tmp, self.path)
