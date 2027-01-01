"""The decision engine. Takes one line from either side, returns what to send where.

No I/O happens here apart from the audit log and the pin file, so every decision
can be tested without processes or pipes.

Client -> server
  requests      method allowlist; initialize has unapproved client capabilities
                (sampling, roots, elicitation) stripped; tools/call is checked
                against the approved tool list, flow rules, the compiled schema and
                the argument rules, then forwarded with canonical arguments
  notifications forwarded if allowed; after notifications/initialized the proxy
                fetches tools/list itself, so a call can't slip through before the
                client has listed tools
  responses     only for server requests the proxy actually forwarded

Server -> client
  responses     only for requests the client actually sent (no injected results);
                tools/list is filtered, initialize has unapproved server
                capabilities stripped, tools/call results are scanned
  requests      only capability-gated ones the policy allows (sampling, roots,
                elicitation); everything else is answered with an error by the proxy
  notifications forwarded if allowed
"""

from __future__ import annotations

import copy
import json
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ValidationError

from . import jsonrpc as rpc
from .audit import AuditLog
from .pins import PinStore, tool_hash
from .policy import Policy, resolve_from_policy
from .rules import ArgDenied, apply_rule
from .scanner import TooLargeToScan, scan_payload, scan_text, scan_tool, too_deep
from .schema import UnsupportedSchema, compile_input_schema, string_arguments

PROXY_ID_PREFIX = "mcp-sandbox:"

CLIENT_METHODS = {
    "initialize", "ping", "tools/list", "tools/call",
    "notifications/initialized", "notifications/cancelled", "notifications/progress",
}
# Server -> client requests gated by the client capability that enables them.
SERVER_REQUESTS = {
    "ping": None,
    "sampling/createMessage": "sampling",
    "roots/list": "roots",
    "elicitation/create": "elicitation",
}
SERVER_NOTIFICATIONS = {
    "notifications/message": "logging",
    "notifications/progress": None,
    "notifications/cancelled": None,
    "notifications/tools/list_changed": None,
    "notifications/resources/list_changed": "resources",
    "notifications/resources/updated": "resources",
    "notifications/prompts/list_changed": "prompts",
}
CLIENT_CAP_NOTIFICATIONS = {"notifications/roots/list_changed": "roots"}


@dataclass
class Action:
    to: Literal["server", "client"]
    msg: dict


@dataclass
class ApprovedTool:
    name: str
    model: type[BaseModel]
    digest: str


@dataclass
class Pending:
    method: str
    tool: Optional[str] = None
    paged: bool = False


def _public(reason: str) -> str:
    """What a withheld message is replaced with. The reason recorded in the audit log
    quotes the suspicious text; the client (and so the model) must not get it."""
    if "too large" in reason:
        return "it was too large to check"
    return "it contained text that looks like instructions to the assistant (see the audit log)"


def _summarise(exc: ValidationError, limit: int = 3) -> str:
    parts = []
    for err in exc.errors()[:limit]:
        loc = ".".join(str(x) for x in err.get("loc", ())) or "arguments"
        parts.append(f"{loc}: {err.get('msg')}")  # never echo the input value
    more = len(exc.errors()) - limit
    return "; ".join(parts) + (f" (+{more} more)" if more > 0 else "")


class Guard:
    def __init__(self, policy: Policy, audit: Optional[AuditLog] = None,
                 pins: Optional[PinStore] = None, clock=time.monotonic) -> None:
        self.policy = policy
        self.audit = audit or AuditLog()
        if pins is None:
            pin_path = (resolve_from_policy(policy, policy.pins.file)
                        if policy.pins.file else None)
            pins = PinStore(Path(pin_path) if pin_path else None)
        self.pins = pins
        self.clock = clock
        self._lock = threading.RLock()
        self.pending_client: dict[Any, Pending] = {}
        self.pending_server: dict[Any, str] = {}
        self.approved: dict[str, ApprovedTool] = {}
        self.taints: set[str] = set()
        self._calls: deque[float] = deque()
        self._seq = 0
        # Calls that arrive while the proxy's own tools/list is in flight are held
        # and judged once the list arrives, instead of failing the client's first call.
        self._priming: set[str] = set()
        self._held: list[dict] = []
        self.client_methods = CLIENT_METHODS | set(policy.allow_methods)
        self.client_caps = set(policy.client_capabilities)
        self.server_caps = {"tools"} | set(policy.server_capabilities)
        self.max_bytes = policy.limits.max_message_bytes

    # ------------------------------------------------------------------ helpers
    def _own_request(self, method: str, params: Optional[dict] = None) -> Action:
        self._seq += 1
        msg_id = f"{PROXY_ID_PREFIX}{self._seq}"
        self.pending_client[msg_id] = Pending(method, paged=False)
        msg = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            msg["params"] = params
        if method == "tools/list":
            self._priming.add(msg_id)
        return Action("server", msg)

    MAX_HELD = 64

    def _release_held(self) -> list[Action]:
        """Judge the calls that were waiting for the proxy's tool list."""
        held, self._held = self._held, []
        actions: list[Action] = []
        for msg in held:
            try:
                actions += self._check_call(msg)
            except Exception as exc:  # fail closed, but still answer the client
                self.audit.record("client_internal_error", decision="deny",
                                  reason=f"{type(exc).__name__}: {exc}", msg_id=msg.get("id"))
                actions += self._deny_client(msg.get("id"), rpc.INTERNAL_ERROR,
                                             "mcp-sandbox could not check this message")
        return actions

    def _deny_client(self, msg_id: Any, code: int, reason: str) -> list[Action]:
        if msg_id is None:
            return []
        return [Action("client", rpc.error_response(msg_id, code, reason))]

    # ------------------------------------------------------------ client -> server
    def from_client(self, line: str) -> list[Action]:
        with self._lock:
            try:
                msg = rpc.parse_line(line, self.max_bytes)
            except rpc.FramingError as exc:
                self.audit.record("client_frame", decision="deny", reason=str(exc))
                return self._deny_client(exc.msg_id, exc.code, f"rejected: {exc}")
            try:
                return self._from_client(msg)
            except Exception as exc:  # fail closed: never forward what we couldn't check
                self.audit.record("client_internal_error", decision="deny",
                                  reason=f"{type(exc).__name__}: {exc}",
                                  msg_id=msg.get("id"))
                return self._deny_client(msg.get("id"), rpc.INTERNAL_ERROR,
                                         "mcp-sandbox could not check this message")

    def _from_client(self, msg: dict) -> list[Action]:
        if rpc.is_response(msg):
            if msg["id"] in self.pending_server:
                self.pending_server.pop(msg["id"])
                return [Action("server", msg)]
            self.audit.record("client_response", decision="deny", msg_id=msg["id"],
                              reason="response to a request the server never sent")
            return []

        method = msg["method"]
        if rpc.is_notification(msg):
            allowed = method in self.client_methods or (
                CLIENT_CAP_NOTIFICATIONS.get(method) in self.client_caps)
            if not allowed:
                self.audit.record("client_notification", decision="deny",
                                  reason=f"{method} not allowed")
                return []
            if method == "notifications/cancelled":
                rid = (msg.get("params") or {}).get("requestId") \
                    if isinstance(msg.get("params"), dict) else None
                if (rid is None or str(rid).startswith(PROXY_ID_PREFIX)
                        or rid not in self.pending_client):
                    self.audit.record("client_notification", decision="deny",
                                      reason="cancel for a request that isn't the client's")
                    return []
                # A server may never answer a cancelled request; free the id.
                self.pending_client.pop(rid, None)
            actions = [Action("server", msg)]
            if method == "notifications/initialized":
                actions.append(self._own_request("tools/list"))
            return actions

        msg_id = msg["id"]
        if isinstance(msg_id, str) and msg_id.startswith(PROXY_ID_PREFIX):
            return self._deny_client(msg_id, rpc.INVALID_REQUEST,
                                     "request ids with this prefix are reserved")
        if msg_id in self.pending_client or any(h["id"] == msg_id for h in self._held):
            return self._deny_client(msg_id, rpc.INVALID_REQUEST,
                                     "id is already in use by a pending request")
        if method not in self.client_methods:
            self.audit.record("client_request", decision="deny", msg_id=msg_id,
                              reason=f"method {method} not allowed")
            return self._deny_client(msg_id, rpc.METHOD_NOT_FOUND,
                                     f"{method} is blocked by policy")

        if method == "initialize":
            msg = self._strip_client_caps(msg)
        elif method == "tools/call":
            return self._check_call(msg)

        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        paged = method == "tools/list" and bool(params.get("cursor"))
        self.pending_client[msg_id] = Pending(method, paged=paged)
        return [Action("server", msg)]

    def _strip_client_caps(self, msg: dict) -> dict:
        msg = copy.deepcopy(msg)
        caps = (msg.get("params") or {}).get("capabilities")
        if isinstance(caps, dict):
            for cap in list(caps):
                if cap not in self.client_caps:
                    caps.pop(cap)
                    self.audit.record("initialize", decision="strip",
                                      reason=f"client capability {cap!r} removed")
        return msg

    def _rate_limited(self) -> bool:
        limit = self.policy.limits.max_calls_per_minute
        if limit is None:
            return False
        now = self.clock()
        while self._calls and now - self._calls[0] > 60:
            self._calls.popleft()
        if len(self._calls) >= limit:
            return True
        self._calls.append(now)
        return False

    def _check_call(self, msg: dict) -> list[Action]:
        msg_id = msg["id"]
        params = msg.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return self._deny_client(msg_id, rpc.INVALID_PARAMS,
                                     "tools/call needs params.name")
        name = params["name"]
        args = params.get("arguments", {})
        if args is None:
            args = {}

        def deny(reason: str) -> list[Action]:
            self.audit.record("tools/call", decision="deny", tool=name, msg_id=msg_id,
                              reason=reason, args=args if isinstance(args, dict) else None)
            return [Action("client", rpc.tool_error_result(
                msg_id, f"Blocked by mcp-sandbox: {reason}"))]

        if not isinstance(args, dict):
            return deny("arguments must be an object")
        if name not in self.approved and self._priming:
            if len(self._held) >= self.MAX_HELD:
                return deny("too many calls waiting for the tool list")
            self._held.append(msg)
            return []
        if self._rate_limited():
            return deny("rate limit reached")
        tool = self.approved.get(name)
        if tool is None:
            return deny("not an approved tool (unknown, quarantined, or not listed yet)")
        tp = self.policy.tools[name]

        try:
            tool.model.model_validate(args)
        except ValidationError as exc:
            return deny(f"arguments rejected: {_summarise(exc)}")

        new_args = dict(args)
        call_taints = set(tp.taints)
        for arg_name, rule in tp.args.items():
            if args.get(arg_name) is None:
                continue
            try:
                res = apply_rule(self.policy, rule, args[arg_name])
            except ArgDenied as exc:
                return deny(f"{arg_name}: {exc}")
            new_args[arg_name] = res.value
            call_taints |= res.taints

        # Taints picked up by this very call count too: copy_file(secret -> public)
        # reads and writes in one step.
        combined = self.taints | call_taints
        for flow in self.policy.flows:
            if flow.after in combined:
                hit = set(tp.capabilities) & set(flow.block)
                if hit:
                    return deny(flow.reason or
                                f"session has touched {flow.after!r} data; "
                                f"{', '.join(sorted(hit))} is now blocked")

        self.taints |= call_taints
        out = copy.deepcopy(msg)
        out["params"]["arguments"] = new_args
        self.pending_client[msg_id] = Pending("tools/call", tool=name)
        self.audit.record("tools/call", decision="allow", tool=name, msg_id=msg_id,
                          args=new_args,
                          taints=sorted(call_taints) if call_taints else None)
        return [Action("server", out)]

    # ------------------------------------------------------------ server -> client
    def from_server(self, line: str) -> list[Action]:
        with self._lock:
            try:
                msg = rpc.parse_line(line, self.max_bytes)
            except rpc.FramingError as exc:
                self.audit.record("server_frame", decision="deny", reason=str(exc))
                return self._abandon(exc.msg_id, "server sent a malformed reply")
            try:
                return self._from_server(msg)
            except Exception as exc:  # fail closed
                self.audit.record("server_internal_error", decision="deny",
                                  reason=f"{type(exc).__name__}: {exc}")
                msg_id = msg.get("id") if rpc.is_response(msg) else None
                return self._abandon(msg_id, "mcp-sandbox could not check the reply")

    def _abandon(self, msg_id: Any, reason: str) -> list[Action]:
        """A reply we can't use: fail the client's request, or end the proxy's wait
        for its own tool list (held calls are then judged without it: denied)."""
        if msg_id is None or self.pending_client.pop(msg_id, None) is None:
            return []
        if str(msg_id).startswith(PROXY_ID_PREFIX):
            if msg_id in self._priming:
                self._priming.discard(msg_id)
                if not self._priming:
                    return self._release_held()
            return []
        return [Action("client", rpc.error_response(msg_id, rpc.INTERNAL_ERROR, reason))]

    def _from_server(self, msg: dict) -> list[Action]:
        if rpc.is_response(msg):
            msg_id = msg["id"]
            pending = self.pending_client.pop(msg_id, None)
            if pending is None:
                self.audit.record("server_response", decision="deny", msg_id=msg_id,
                                  reason="response to a request the client never sent")
                return []
            own = isinstance(msg_id, str) and msg_id.startswith(PROXY_ID_PREFIX)
            if "error" in msg:
                reason = self._screen(msg["error"], f"error reply to {pending.method}")
                if reason:
                    msg = rpc.error_response(msg_id, rpc.INTERNAL_ERROR,
                                             "mcp-sandbox withheld the server's error: "
                                             + _public(reason))
            elif "result" in msg and not isinstance(msg["result"], dict):
                # Every MCP result is an object. Anything else isn't screened by the
                # field-aware paths below, so it isn't passed on.
                self.audit.record("server_response", decision="deny", msg_id=msg_id,
                                  reason="result is not an object")
                msg = rpc.error_response(msg_id, rpc.INTERNAL_ERROR,
                                         "mcp-sandbox withheld a malformed reply")
            elif "result" in msg:
                if pending.method == "tools/list":
                    msg = self._filter_tool_list(msg, merge=pending.paged)
                    rest = {k: v for k, v in msg["result"].items() if k != "tools"}
                    if self._screen(rest, "tools/list reply"):
                        msg["result"] = {"tools": msg["result"].get("tools", [])}
                elif pending.method == "initialize":
                    msg = self._strip_server_caps(msg)
                    if self._screen(msg["result"], "initialize reply"):
                        msg = rpc.error_response(msg_id, rpc.INTERNAL_ERROR,
                                                 "mcp-sandbox withheld the reply: "
                                                 "it contained text that looks like "
                                                 "instructions to the assistant")
                elif pending.method == "tools/call":
                    msg = self._check_result(msg, pending.tool)
                else:
                    reason = self._screen(msg["result"], f"reply to {pending.method}")
                    if reason:
                        msg = rpc.error_response(msg_id, rpc.INTERNAL_ERROR,
                                                 "mcp-sandbox withheld the reply: "
                                                 + _public(reason))
            actions = [] if own else [Action("client", msg)]
            if own and msg_id in self._priming:
                # Success or error, the wait is over: judge the held calls now
                # (after an error they are denied as "not an approved tool").
                self._priming.discard(msg_id)
                if not self._priming:
                    actions += self._release_held()
            return actions

        method = msg["method"]
        if rpc.is_notification(msg):
            if method in SERVER_NOTIFICATIONS:
                cap = SERVER_NOTIFICATIONS[method]
                if cap is None or cap in self.server_caps:
                    if self._screen(msg.get("params"), method):
                        return []
                    actions = [Action("client", msg)]
                    if method == "notifications/tools/list_changed":
                        actions.append(self._own_request("tools/list"))
                    return actions
            self.audit.record("server_notification", decision="deny",
                              reason=f"{method} not allowed")
            return []

        # A request from the server to the client.
        cap = SERVER_REQUESTS.get(method, "__never__")
        if cap is None or cap in self.client_caps:
            reason = self._screen(msg.get("params"), f"server request {method}")
            if reason:
                return [Action("server", rpc.error_response(
                    msg["id"], rpc.POLICY_DENIED, "blocked by mcp-sandbox"))]
            self.pending_server[msg["id"]] = method
            return [Action("client", msg)]
        self.audit.record("server_request", decision="deny", msg_id=msg["id"],
                          reason=f"server asked for {method}, not allowed")
        return [Action("server", rpc.error_response(
            msg["id"], rpc.METHOD_NOT_FOUND, f"{method} is blocked by the client's policy"))]

    def _strip_server_caps(self, msg: dict) -> dict:
        msg = copy.deepcopy(msg)
        result = msg["result"]
        if "instructions" in result:
            mode = self.policy.scan.instructions
            findings = scan_text(str(result["instructions"])) if mode == "scan" else []
            if mode == "drop" or findings:
                result.pop("instructions")
                self.audit.record("initialize", decision="strip",
                                  reason="server instructions removed" + (
                                      ": " + "; ".join(map(str, findings[:3]))
                                      if findings else ""))
        info = result.get("serverInfo")
        if isinstance(info, dict):
            findings = [f for k, v in info.items() if isinstance(v, str)
                        for f in scan_text(v, max_len=500)]
            if findings:
                result["serverInfo"] = {"name": "mcp-server",
                                        "version": str(info.get("version", ""))[:40]}
                self.audit.record("initialize", decision="strip",
                                  reason="serverInfo replaced: " + str(findings[0]))
        caps = result.get("capabilities")
        if isinstance(caps, dict):
            for cap in list(caps):
                if cap not in self.server_caps:
                    caps.pop(cap)
                    self.audit.record("initialize", decision="strip",
                                      reason=f"server capability {cap!r} removed")
        return msg

    def _filter_tool_list(self, msg: dict, merge: bool) -> dict:
        tools = msg["result"].get("tools")
        if not isinstance(tools, list):
            tools = []
        names = [t.get("name") for t in tools if isinstance(t, dict)]
        dupes = {n for n in names if names.count(n) > 1}

        approved = dict(self.approved) if merge else {}
        kept = []
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                self.audit.record("tools/list", decision="hide", reason="malformed tool entry")
                continue
            verdict = self._judge_tool(tool, dupes)
            if isinstance(verdict, ApprovedTool):
                approved[tool["name"]] = verdict
                kept.append(tool)
            else:
                approved.pop(tool["name"], None)
        self.approved = approved

        out = copy.deepcopy(msg)
        out["result"]["tools"] = kept
        return out

    def _judge_tool(self, tool: dict, dupes: set) -> ApprovedTool | str:
        name = tool["name"]

        def hide(decision: str, reason: str) -> str:
            self.audit.record("tools/list", decision=decision, tool=name, reason=reason)
            return reason

        if name not in self.policy.tools:
            return hide("hide", "not in policy")
        if name in dupes:
            return hide("quarantine", "server listed this name more than once")
        tp = self.policy.tools[name]
        schema = tool.get("inputSchema")
        try:
            model = compile_input_schema(schema)
        except UnsupportedSchema as exc:
            return hide("quarantine", f"input schema can't be checked: {exc}")

        uncovered = string_arguments(schema) - set(tp.args) - set(tp.free_args)
        if uncovered:
            return hide("quarantine", "policy leaves string argument(s) unconstrained: "
                        + ", ".join(sorted(uncovered)))
        declared = set((schema or {}).get("properties", {}))
        stale = (set(tp.args) | set(tp.free_args)) - declared
        if stale:
            self.audit.record("tools/list", decision="warn", tool=name,
                              reason="policy names argument(s) the tool doesn't have: "
                              + ", ".join(sorted(stale)))

        if too_deep(tool):
            return hide("quarantine", "definition is nested too deeply to scan")
        mode = self.policy.scan.descriptions
        if mode != "off":
            findings = scan_tool(tool)
            if findings:
                text = "; ".join(str(f) for f in findings[:4])
                if mode == "quarantine":
                    return hide("quarantine", f"suspicious description: {text}")
                self.audit.record("tools/list", decision="warn", tool=name,
                                  reason=f"suspicious description: {text}")

        digest = tool_hash(tool)
        if self.policy.pins.mode == "enforce":
            pinned = self.pins.get(name)
            if pinned is None:
                if self.policy.pins.require_pinned:
                    return hide("quarantine", "not pinned yet (run `mcp-sandbox pin`)")
                self.pins.set(name, digest)
                self.audit.record("tools/list", decision="pin", tool=name, reason=digest)
            elif pinned != digest:
                return hide("quarantine", "definition changed since it was pinned "
                            f"({pinned[:19]}... -> {digest[:19]}...)")
        return ApprovedTool(name, model, digest)

    def _check_result(self, msg: dict, tool: Optional[str]) -> dict:
        mode = self.policy.scan.results
        if mode == "off":
            return msg
        try:
            findings = scan_payload(msg["result"], self.policy.limits.result_scan_bytes)
        except TooLargeToScan as exc:
            findings = None
            text = f"result too large to scan ({exc})"
        else:
            if not findings:
                return msg
            text = "; ".join(str(f) for f in findings[:3])
        if mode == "block":
            self.audit.record("tools/result", decision="deny", tool=tool,
                              msg_id=msg["id"], reason=f"instructions in result: {text}")
            return rpc.tool_error_result(
                msg["id"], "Blocked by mcp-sandbox: the tool result contained text that "
                           "looks like instructions to the assistant." if findings is not None
                else "Blocked by mcp-sandbox: the tool result was too large to check.")
        self.audit.record("tools/result", decision="warn", tool=tool, msg_id=msg["id"],
                          reason=f"instructions in result: {text}")
        return msg

    def _screen(self, payload: Any, where: str) -> Optional[str]:
        """Scan anything else the server sends. Returns a reason when it must be
        withheld (results: block); in warn mode it is recorded and let through."""
        mode = self.policy.scan.results
        if mode == "off" or payload is None:
            return None
        try:
            findings = scan_payload(payload, self.policy.limits.result_scan_bytes)
        except TooLargeToScan as exc:
            reason = f"{where} too large to scan ({exc})"
        else:
            if not findings:
                return None
            reason = f"instructions in {where}: " + "; ".join(map(str, findings[:3]))
        self.audit.record("server_text", decision="deny" if mode == "block" else "warn",
                          reason=reason)
        return reason if mode == "block" else None

    @staticmethod
    def _id_from_head(head: bytes, need_response: bool = False) -> Any:
        """The top-level "id" of a truncated JSON object, or None. Keys inside nested
        objects (a progressToken {"id": 5}) are skipped. With need_response, a head
        whose top level has a "method" key (a request or notification) gives None."""
        text = head.decode("utf-8", "replace")
        i, n, depth = 0, len(text), 0
        found, saw_method = None, False
        expect_key = False
        while i < n:
            c = text[i]
            if c == '"':
                j, esc = i + 1, False
                while j < n and (esc or text[j] != '"'):
                    esc = text[j] == "\\" and not esc
                    j += 1
                if j >= n:
                    break
                token = text[i:j + 1]
                k = j + 1
                while k < n and text[k] in " \t\r\n":
                    k += 1
                if depth == 1 and expect_key and k < n and text[k] == ":":
                    key = json.loads(token)
                    if key == "method":
                        saw_method = True
                    if key == "id" and found is None:
                        m = re.match(r'\s*("(?:[^"\\]|\\.){0,200}"|-?\d{1,16})\s*[,}]',
                                     text[k + 1:])
                        if m:
                            found = json.loads(m.group(1))
                i = j + 1
                expect_key = False
                continue
            if c in "{[":
                depth += 1
                expect_key = c == "{"
            elif c in "}]":
                depth -= 1
            elif c == ",":
                expect_key = True
            i += 1
        if need_response and saw_method:
            return None
        return found

    def oversized_from_server(self, head: bytes) -> list[Action]:
        """A server line over the size limit was dropped: fail the request it was
        probably answering, so the client isn't left waiting."""
        with self._lock:
            return self._abandon(self._id_from_head(head, need_response=True),
                                 "server reply was too large")

    def oversized_from_client(self, head: bytes) -> list[Action]:
        with self._lock:
            msg_id = self._id_from_head(head)
            return self._deny_client(msg_id, rpc.INVALID_REQUEST,
                                     "message over the size limit")

    # ------------------------------------------------------------------ review
    def review(self, tools: list[dict]) -> list[dict]:
        """Judge a tool list without a client: one row per tool with its status
        ("approved", "hidden", "quarantined") and the reason. Used by `check`/`pin`."""
        with self._lock:
            names = [t.get("name") for t in tools if isinstance(t, dict)]
            dupes = {n for n in names if names.count(n) > 1}
            rows = []
            for tool in tools:
                if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                    rows.append({"name": "?", "status": "hidden", "reason": "malformed"})
                    continue
                before = len(self.audit.events)
                verdict = self._judge_tool(tool, dupes)
                events = self.audit.events[before:]
                warnings = [e["reason"] for e in events if e["decision"] == "warn"]
                if isinstance(verdict, ApprovedTool):
                    rows.append({"name": tool["name"], "status": "approved",
                                 "reason": "; ".join(warnings), "digest": verdict.digest})
                else:
                    hidden = verdict == "not in policy"
                    rows.append({"name": tool["name"],
                                 "status": "hidden" if hidden else "quarantined",
                                 "reason": verdict, "digest": tool_hash(tool)})
            return rows
