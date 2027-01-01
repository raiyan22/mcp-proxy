"""Argument rules: where confused-deputy calls are stopped.

The MCP server runs with its own (usually broad) permissions. The agent calling it
may have been steered by text it read, so the proxy checks each argument against
what the *user* granted, not what the server allows.

Path rule
---------
A path is resolved the way the server will resolve it and must land inside one of
the rule's roots: ".." lexically first, then missing components respelled to their
on-disk Unicode spelling (the filesystem server does this), then symlinks, junctions,
case and 8.3 names through the OS. The resolved absolute path is what gets
forwarded. Every component of it that exists is spelled exactly as on disk, so the
server has nothing left to reinterpret. This matches server-filesystem 2.6.0; a
server that resolves paths in some other way can still differ.

Refused outright, because Windows would read them as something other than they look:
NUL and control characters, device and UNC prefixes (\\\\?\\, \\\\.\\, \\\\server\\),
alternate data streams (file.txt:hidden), trailing dots/spaces in a component (the OS
strips them, so "secret.txt." is "secret.txt"), reserved device names (CON, NUL, COM1,
...), and unresolved 8.3 short names ("SECRET~1.TXT").

Known gap: there is time between the check and the server opening the file. A
process that can swap a symlink inside an allowed root in that window can win the
race (TOCTOU). The server's own checks are the second line here.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import socket
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from .policy import PathArg, Policy, RootSpec, StringArg, UrlArg, resolve_from_policy

WINDOWS = os.name == "nt"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?$",
                       re.IGNORECASE)
_SHORT_NAME = re.compile(r"~\d")


class ArgDenied(ValueError):
    """An argument violates the policy. The message is safe to show the model."""


@dataclass
class ArgResult:
    value: Any                       # possibly rewritten (canonical absolute path)
    taints: set[str] = field(default_factory=set)


# --------------------------------------------------------------------------- paths

@dataclass(frozen=True)
class _Root:
    path: str        # realpath, normcased for comparison
    display: str
    taint: Optional[str]


def _norm(p: str) -> str:
    return os.path.normcase(p) if WINDOWS else p


def _roots(policy: Policy, rule: PathArg) -> list[_Root]:
    out = []
    for r in rule.roots:
        spec = r if isinstance(r, RootSpec) else RootSpec(path=r)
        real = os.path.realpath(resolve_from_policy(policy, spec.path))
        out.append(_Root(_norm(real), real, spec.taint))
    # Most specific root first, so a tainted sub-root wins over its parent.
    return sorted(out, key=lambda r: len(r.path), reverse=True)


def _lexical_checks(raw: str) -> None:
    if not raw:
        raise ArgDenied("empty path")
    if _CONTROL.search(raw):
        raise ArgDenied("path contains control characters")
    if WINDOWS:
        if raw.startswith(("\\\\", "//")):
            raise ArgDenied("UNC and device paths are not allowed")
        # A colon is only legal as the drive separator ("C:").
        if ":" in raw[2:] or (":" in raw[:2] and not re.match(r"^[A-Za-z]:", raw)):
            raise ArgDenied("alternate data streams / colons are not allowed")
        # "C:foo" is relative to drive C's current directory, and joining it onto a
        # base makes pathlib switch drives. Only "C:\..." or "C:/..." is accepted.
        if re.match(r"^[A-Za-z]:", raw) and not re.match(r"^[A-Za-z]:[\\/]", raw):
            raise ArgDenied("drive-relative paths are not allowed")
        for part in re.split(r"[\\/]", raw):
            if part in ("", ".", ".."):
                continue
            if part != part.rstrip(" ."):
                raise ArgDenied("path components may not end with a dot or space")
            if _RESERVED.match(part):
                raise ArgDenied(f"reserved device name {part!r}")


def _match_key(name: str) -> str:
    """The server's unicodeMatchKey: NFC, and every Unicode space separator (Zs)
    read as U+0020."""
    name = unicodedata.normalize("NFC", name)
    return "".join(" " if unicodedata.category(c) == "Zs" else c for c in name)


def _respell(p: Path) -> Path:
    """Spell each component the way it exists on disk, as the server will.

    @modelcontextprotocol/server-filesystem (lib.js respellMissingEntry) opens a
    component that is missing as spelled by looking for exactly one entry of the
    directory with the same _match_key, so "team\\u00a0docs" opens "team docs".
    Checking the literal spelling would check a path that doesn't exist while the
    server opens another. Here the on-disk spelling is used instead, so the forwarded
    path names existing entries byte for byte and the server has nothing to respell.
    Two equivalent entries are refused, as the server refuses them.
    """
    parts = p.parts
    cur = Path(parts[0])
    for i, part in enumerate(parts[1:], start=1):
        if any(unicodedata.category(c) == "Cn" for c in part):
            # Unassigned here but maybe assigned in the server's newer Unicode data,
            # where NFC could compose it differently.
            raise ArgDenied("path contains unassigned Unicode characters")
        candidate = cur / part
        if os.path.lexists(candidate):
            cur = candidate
            continue
        try:
            entries = os.listdir(cur)
        except (PermissionError, FileNotFoundError, NotADirectoryError):
            entries = []
        except OSError as exc:
            raise ArgDenied(f"cannot inspect folder: {exc.strerror}") from None
        key = _match_key(part)
        matches = [e for e in entries if _match_key(e) == key]
        if len(matches) > 1:
            raise ArgDenied("ambiguous Unicode path component")
        if not matches:
            return cur.joinpath(*parts[i:])  # the missing tail; nothing to respell
        cur = cur / matches[0]
    return cur


def check_path(policy: Policy, rule: PathArg, raw: Any) -> ArgResult:
    if not isinstance(raw, str):
        raise ArgDenied("path must be a string")
    _lexical_checks(raw)

    p = Path(raw).expanduser() if raw.startswith("~") else Path(raw)
    if not p.is_absolute():
        if not policy.path_base:
            raise ArgDenied("relative paths are not allowed (no path_base in policy)")
        p = resolve_from_policy(policy, policy.path_base) / p
    # Same order as the server: ".." is resolved lexically first, then each missing
    # component is respelled the way the server respells it, then links are followed.
    p = _respell(Path(os.path.normpath(p)))
    real = _resolve_path(p)
    # Forward a link as the link (its real parent plus its own name), so the server
    # still sees a link where there is one and its own rules for links (it won't
    # move or delete through one) still apply. Containment is judged on the target.
    forward = real
    if _is_link(p):
        forward = os.path.join(_resolve_path(p.parent), p.name)
    if WINDOWS and any(_SHORT_NAME.search(part) for part in Path(real).parts[1:]):
        raise ArgDenied("8.3 short names are not allowed; use the full name")

    cmp = _norm(real)
    roots = _roots(policy, rule)
    for root in roots:
        if _inside(cmp, root.path):
            rel = os.path.relpath(real, root.display)
            rel_posix = PurePosixPath(*Path(rel).parts).as_posix() if rel != "." else ""
            _check_deny(rule, rel_posix)
            taints = {root.taint} if root.taint else set()
            # A folder that contains a tainted root exposes it too: directory_tree or
            # search_files on the parent of secrets/ lists what is inside secrets/.
            taints |= {r.taint for r in roots if r.taint and _inside(r.path, cmp)}
            return ArgResult(forward, taints)
    raise ArgDenied("path is outside the allowed folders")


def _resolve_path(p: Path) -> str:
    """realpath, repeated with respelling until nothing changes.

    realpath copies a link's target text into the result as written, and a dangling
    target such as "public/team\\u00a0docs" stays dangling. The server walks a link's
    target one component at a time and respells there too, so it would land on
    "team docs". Respelling the result and resolving again until it stops changing
    does the same. A path that never settles is refused.
    """
    cur = os.path.realpath(p)
    for _ in range(64):
        respelled = str(_respell(Path(cur)))
        if respelled == cur:
            if cur.startswith("\\\\?\\"):
                raise ArgDenied("path resolves to a device path")
            _refuse_unresolved_links(cur)
            return cur
        cur = os.path.realpath(respelled)
    raise ArgDenied("path does not settle (link loop)")


def _refuse_unresolved_links(resolved: str) -> None:
    """A fully resolved path has no links left in it. If one is still there, the OS
    couldn't follow it (Windows won't open a junction whose stored target isn't
    normalised, e.g. "\\\\??\\C:\\w\\public\\..\\secrets\\key"), but the server reads
    the target text and walks it itself. The proxy can't know where that lands, so
    the path is refused."""
    parts = Path(resolved).parts
    cur = Path(parts[0])
    for part in parts[1:]:
        cur = cur / part
        if not os.path.lexists(cur):
            return  # the missing tail has no links in it
        if _is_link(cur):
            raise ArgDenied("path goes through a link that can't be resolved")


def _is_link(p: Path) -> bool:
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if os.path.islink(p):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)  # reparse point (junction)


def _inside(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("\\/") + os.sep)


def _check_deny(rule: PathArg, rel_posix: str) -> None:
    low = rel_posix.lower()
    parts = [x for x in low.split("/") if x]
    for pattern in rule.deny:
        pat = pattern.lower()
        if "/" in pat:
            if fnmatch.fnmatchcase(low, pat) or fnmatch.fnmatchcase(low, pat.lstrip("*/")):
                raise ArgDenied(f"path matches a denied pattern ({pattern})")
        elif any(fnmatch.fnmatchcase(part, pat) for part in parts):
            raise ArgDenied(f"path matches a denied pattern ({pattern})")


# ---------------------------------------------------------------------------- urls

def _host_ok(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for a in allowed:
        a = a.lower().rstrip(".")
        if a.startswith("*."):
            if host.endswith(a[1:]) and host != a[2:]:
                return True
        elif host == a:
            return True
    return False


def _resolve(host: str) -> list:
    try:
        return [ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host, None)]
    except (socket.gaierror, ValueError):
        return []


def check_url(rule: UrlArg, raw: Any) -> ArgResult:
    if not isinstance(raw, str):
        raise ArgDenied("url must be a string")
    if _CONTROL.search(raw) or " " in raw.strip() or "\\" in raw:
        raise ArgDenied("url contains characters that parsers disagree on")
    u = urllib.parse.urlsplit(raw.strip())
    if u.scheme.lower() not in [s.lower() for s in rule.schemes]:
        raise ArgDenied(f"scheme {u.scheme!r} not allowed")
    if u.username or u.password or "@" in u.netloc:
        raise ArgDenied("credentials in urls are not allowed")
    host = u.hostname or ""
    if not host or not _host_ok(host, rule.allow_hosts):
        raise ArgDenied(f"host {host!r} is not on the allowlist")
    if not rule.allow_private:
        try:
            ips = [ipaddress.ip_address(host)]
        except ValueError:
            ips = _resolve(host)
        for ip in ips:
            if not ip.is_global:
                raise ArgDenied(f"{host} resolves to a non-public address")
    return ArgResult(urllib.parse.urlunsplit(u))


# ------------------------------------------------------------------------- strings

def check_string(rule: StringArg, raw: Any) -> ArgResult:
    if not isinstance(raw, str):
        raise ArgDenied("value must be a string")
    if rule.max_length is not None and len(raw) > rule.max_length:
        raise ArgDenied(f"value longer than {rule.max_length} characters")
    if rule.pattern is not None and not re.fullmatch(rule.pattern, raw):
        raise ArgDenied("value does not match the allowed pattern")
    for pat in rule.deny_patterns:
        if re.search(pat, raw, re.IGNORECASE):
            raise ArgDenied("value matches a denied pattern")
    return ArgResult(raw)


# -------------------------------------------------------------------------- driver

def apply_rule(policy: Policy, rule, value: Any) -> ArgResult:
    """Apply a rule to a value or to every string in a list of values."""
    if isinstance(value, list):
        out, taints = [], set()
        for item in value:
            r = apply_rule(policy, rule, item)
            out.append(r.value)
            taints |= r.taints
        return ArgResult(out, taints)
    if isinstance(rule, PathArg):
        return check_path(policy, rule, value)
    if isinstance(rule, UrlArg):
        return check_url(rule, value)
    return check_string(rule, value)
