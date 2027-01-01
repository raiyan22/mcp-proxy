"""Strict JSON-RPC 2.0 framing for MCP's stdio transport.

The proxy decides on the message *it* parsed, so anything the server might read
differently is refused instead of forwarded:

  * duplicate keys ({"name":"read","name":"write"}) - parsers disagree on which wins
  * batches (JSON arrays) - removed from MCP in 2025-06-18, and a place to hide calls
  * non-object messages, a wrong "jsonrpc" version, oversized lines
  * lone surrogates and NaN/Infinity, which some parsers accept and others reject

Messages are re-encoded from the parsed object before forwarding, so the bytes the
server receives are exactly the structure that was checked.
"""

from __future__ import annotations

import json
from typing import Any

MAX_MESSAGE_BYTES = 4 * 1024 * 1024

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
POLICY_DENIED = -32001  # implementation-defined server error range


class FramingError(ValueError):
    """The line is not a single, unambiguous JSON-RPC 2.0 message."""

    def __init__(self, message: str, code: int = INVALID_REQUEST, msg_id: Any = None):
        super().__init__(message)
        self.code = code
        self.msg_id = msg_id


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise FramingError(f"duplicate key {key!r}", PARSE_ERROR)
        out[key] = value
    return out


def _reject_constant(name: str) -> None:
    raise FramingError(f"non-standard JSON constant {name}", PARSE_ERROR)


def _lenient_id(text: str) -> Any:
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    if isinstance(obj, dict):
        msg_id = obj.get("id")
        if isinstance(msg_id, (str, int)) and not isinstance(msg_id, bool):
            return msg_id
    return None


def _check_strings(value: Any) -> None:
    """Reject lone surrogates anywhere in the message (they don't survive UTF-8)."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            try:
                v.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise FramingError("lone surrogate in string", PARSE_ERROR) from exc
        elif isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)


def parse_line(line: str | bytes, max_bytes: int = MAX_MESSAGE_BYTES) -> dict:
    """Parse one stdio line into a validated JSON-RPC message object."""
    raw = line if isinstance(line, bytes) else line.encode("utf-8", "surrogatepass")
    if len(raw) > max_bytes:
        raise FramingError(f"message over {max_bytes} bytes", INVALID_REQUEST)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FramingError("message is not valid UTF-8", PARSE_ERROR) from exc

    try:
        msg = json.loads(text, object_pairs_hook=_no_duplicates,
                         parse_constant=_reject_constant)
    except FramingError as exc:
        # The message is rejected either way; recover the id only so the error
        # reply reaches the caller instead of leaving it waiting.
        exc.msg_id = _lenient_id(text)
        raise
    except ValueError as exc:
        raise FramingError(f"invalid JSON: {exc}", PARSE_ERROR) from exc

    if isinstance(msg, list):
        raise FramingError("JSON-RPC batches are not accepted", INVALID_REQUEST)
    if not isinstance(msg, dict):
        raise FramingError("message must be a JSON object", INVALID_REQUEST)
    _check_strings(msg)

    msg_id = msg.get("id")
    if msg.get("jsonrpc") != "2.0":
        raise FramingError('"jsonrpc" must be "2.0"', INVALID_REQUEST, msg_id)
    if "id" in msg and not (msg_id is None or isinstance(msg_id, (str, int))
                            and not isinstance(msg_id, bool)):
        raise FramingError("id must be a string or integer", INVALID_REQUEST)
    if isinstance(msg_id, int) and abs(msg_id) > 2 ** 53 - 1:
        # JavaScript peers round these, so two ids could be read as one.
        raise FramingError("integer id out of the exactly representable range",
                           INVALID_REQUEST)
    if "method" in msg:
        if not isinstance(msg["method"], str) or not msg["method"]:
            raise FramingError("method must be a non-empty string", INVALID_REQUEST, msg_id)
        if "params" in msg and not isinstance(msg["params"], (dict, list)):
            raise FramingError("params must be an object or array", INVALID_REQUEST, msg_id)
    elif "result" in msg or "error" in msg:
        if "id" not in msg:
            raise FramingError("response without id", INVALID_REQUEST)
        if ("result" in msg) == ("error" in msg):
            raise FramingError("response needs exactly one of result/error",
                               INVALID_REQUEST, msg_id)
    else:
        raise FramingError("neither a request, notification nor response",
                           INVALID_REQUEST, msg_id)
    return msg


def encode(msg: dict) -> str:
    """Canonical single-line encoding used for everything the proxy forwards."""
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False)


def is_request(msg: dict) -> bool:
    return "method" in msg and "id" in msg


def is_notification(msg: dict) -> bool:
    return "method" in msg and "id" not in msg


def is_response(msg: dict) -> bool:
    return "method" not in msg and ("result" in msg or "error" in msg)


def error_response(msg_id: Any, code: int, message: str, data: Any = None) -> dict:
    err: dict = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def tool_error_result(msg_id: Any, text: str) -> dict:
    """A tools/call result with isError, so the model sees why it was blocked."""
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True}}
