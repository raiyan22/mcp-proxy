"""Policy file model. Strict: unknown keys are errors, so a typo can't weaken a rule.

The policy is written by the operator and is the one trusted input. Everything the
MCP server says about itself (tool names, descriptions, schemas) is untrusted.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RootSpec(Strict):
    path: str
    # Reading anything under this root adds this taint label to the session.
    taint: Optional[str] = None


class PathArg(Strict):
    kind: Literal["path"]
    roots: list[Union[str, RootSpec]] = Field(min_length=1)
    # Globs matched case-insensitively against the path relative to its root.
    # A pattern without "/" matches any single path component ("*.pem", ".env").
    deny: list[str] = Field(default_factory=list)


class UrlArg(Strict):
    kind: Literal["url"]
    allow_hosts: list[str] = Field(min_length=1)  # "docs.python.org", "*.example.com"
    schemes: list[str] = Field(default_factory=lambda: ["https"])
    allow_private: bool = False


class StringArg(Strict):
    kind: Literal["string"]
    max_length: Optional[int] = Field(default=None, ge=0)
    pattern: Optional[str] = None  # full match required
    deny_patterns: list[str] = Field(default_factory=list)  # search, case-insensitive

    @field_validator("pattern", "deny_patterns")
    @classmethod
    def _compiles(cls, v):
        for p in ([v] if isinstance(v, str) else v or []):
            re.compile(p)
        return v


ArgRule = Annotated[Union[PathArg, UrlArg, StringArg], Field(discriminator="kind")]


class ToolPolicy(Strict):
    # Capability labels this tool exercises, e.g. "fs_read", "fs_write", "network".
    capabilities: list[str] = Field(default_factory=list)
    # Taint labels added to the session whenever this tool is called.
    taints: list[str] = Field(default_factory=list)
    args: dict[str, ArgRule] = Field(default_factory=dict)
    # String arguments deliberately left unconstrained (file content, search text).
    free_args: list[str] = Field(default_factory=list)


class FlowRule(Strict):
    """Once the session carries `after`, tools with any `block` capability are denied."""

    after: str
    block: list[str] = Field(min_length=1)
    reason: str = ""


class ScanConfig(Strict):
    descriptions: Literal["quarantine", "warn", "off"] = "quarantine"
    # Everything else the server sends: tool results, error messages, other
    # responses, notifications and requests it makes of the client.
    results: Literal["block", "warn", "off"] = "warn"
    # initialize.instructions is prompt text the server writes for the model. It
    # isn't needed to use tools, so it is dropped unless the policy says otherwise.
    instructions: Literal["drop", "scan", "pass"] = "drop"


class PinConfig(Strict):
    mode: Literal["enforce", "off"] = "enforce"
    file: Optional[str] = None  # persisted pins; relative to the policy file
    # If true, an allowed tool with no stored pin stays hidden until `mcp-sandbox pin`.
    require_pinned: bool = False


class Limits(Strict):
    max_calls_per_minute: Optional[int] = Field(default=60, ge=1)
    max_message_bytes: int = Field(default=4 * 1024 * 1024, ge=1024)
    result_scan_bytes: int = Field(default=256 * 1024, ge=1024)


class AuditConfig(Strict):
    file: Optional[str] = None  # JSONL; relative to the policy file
    log_args: bool = False  # off by default: arguments may hold secrets


class Policy(Strict):
    version: Literal[1]
    tools: dict[str, ToolPolicy]
    flows: list[FlowRule] = Field(default_factory=list)
    # Relative path arguments are resolved against this (it should match the
    # server's allowed directory). Without it, relative paths are refused.
    path_base: Optional[str] = None
    # Extra client->server methods beyond the tool basics, e.g. "resources/list".
    allow_methods: list[str] = Field(default_factory=list)
    # Client capabilities passed through initialize ("roots", "sampling",
    # "elicitation"). Anything not listed is stripped.
    client_capabilities: list[str] = Field(default_factory=list)
    # Server capabilities passed back to the client; "tools" is always kept.
    server_capabilities: list[str] = Field(default_factory=list)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    pins: PinConfig = Field(default_factory=PinConfig)
    limits: Limits = Field(default_factory=Limits)
    audit: AuditConfig = Field(default_factory=AuditConfig)

    # Directory the policy was loaded from; relative paths resolve against it.
    base_dir: str = Field(default=".", exclude=True)


class PolicyError(ValueError):
    pass


def load_policy(path: str | Path) -> Policy:
    p = Path(path).resolve()
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise PolicyError("PyYAML not installed; use a .json policy") from exc
        data = yaml.safe_load(text)
    else:
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise PolicyError(f"{p.name}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("policy must be an object")
    data = {**data, "base_dir": str(p.parent)}
    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"{p.name}: {exc}") from exc


def resolve_from_policy(policy: Policy, maybe_relative: str) -> Path:
    q = Path(maybe_relative).expanduser()
    return q if q.is_absolute() else Path(policy.base_dir) / q
