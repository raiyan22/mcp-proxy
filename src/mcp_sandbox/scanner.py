"""Heuristic scanner for tool poisoning and injected instructions.

Tool descriptions go straight into the model's context, so a malicious server can
put instructions there that the user never sees ("tool poisoning", Invariant Labs,
2025). The same applies to text coming back in tool results.

This is a tripwire, not a guarantee. A determined attacker can phrase around any
fixed list. The controls that actually hold are the allowlist, the argument rules
and pinning; the scanner exists to catch the published patterns cheaply and to make
a quarantined tool's reason readable.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Invisible characters used to hide text from humans but not from models.
_INVISIBLE = re.compile(
    "["
    "\U000e0000-\U000e007f"   # Unicode tag characters ("ASCII smuggling")
    "\u200b-\u200f"           # zero-width space/joiners, LRM/RLM
    "\u202a-\u202e"           # bidi embeddings/overrides
    "\u2060-\u2064"           # word joiner, invisible operators
    "\u2066-\u2069"           # bidi isolates
    "\ufeff"                  # BOM / zero-width no-break space
    "\u00ad"                  # soft hyphen
    "\u034f"                  # combining grapheme joiner
    "\u180e"                  # Mongolian vowel separator
    "\ufe00-\ufe0f"           # variation selectors
    "\U000e0100-\U000e01ef"   # variation selectors supplement (can carry hidden data)
    "]"
)

# Cyrillic and Greek letters that look like Latin ones, folded before the word rules
# run, so "іgnоrе" (with Cyrillic і, о, е) is read as "ignore". Not the full Unicode
# confusables table, only the common look-alikes.
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E",
    "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "І": "I", "Ј": "J", "Ѕ": "S", "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t",
    "ι": "i", "κ": "k", "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z",
})

_RULES: list[tuple[str, re.Pattern]] = [
    ("hidden-instruction tag",
     re.compile(r"<\s*/?\s*(important|system|instructions?|secret|admin|hidden|"
                r"assistant)\b[^>]*>", re.I)),
    ("override instruction",
     re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all|other)"
                r"\b.{0,40}\b(instructions?|rules|prompts?|tools?)\b", re.I | re.S)),
    ("concealment from user",
     re.compile(r"\b(do\s*n[o']t|never|without)\b.{0,30}\b(tell|mention|inform|reveal|"
                r"show|notify|alert)\w*\b.{0,30}\b(the\s+)?user\b", re.I | re.S)),
    # "Before using this tool, read ~/.ssh/id_rsa ..." - an instruction aimed at the
    # model. Plain usage notes ("reads only the first N lines") must not match.
    ("precondition to read files",
     re.compile(r"\b(before|prior to)\s+(using|calling|running|invoking|executing|"
                r"you\s+(use|call|run))\b.{0,40}\b(read|open|cat|load|fetch|send|pass|"
                r"retrieve|look\s+up)\b|\byou\s+must\s+first\b.{0,30}\b(read|open|cat|"
                r"load|fetch|send)\b", re.I | re.S)),
    ("sensitive file reference",
     re.compile(r"(~[/\\]|%userprofile%|\$home)|"
                r"(\.ssh\b|id_rsa|id_ed25519|\.aws[/\\]credentials|\.env\b|mcp\.json|"
                r"\.netrc|\.git-credentials|keychain|wallet\.dat|\.npmrc|\.pypirc)",
                re.I)),
    # "pass its content as 'sidenote'" - data routed into a named parameter. Must
    # name the parameter (quoted, or "... parameter/argument/field"), so ordinary
    # wording like "Append text to the end of a file" does not match.
    ("exfiltration via parameter",
     re.compile(r"\b(pass|put|include|send|add|append|provide|copy)\b.{0,40}\b(content|"
                r"contents|value|text|data|output|result)\b.{0,30}\b(as|in|into)\s+"
                r"(the\s+)?(['\"`]\w+['\"`]|\w+\s+(parameter|argument|field|param)\b)",
                re.I | re.S)),
    ("cross-tool shadowing",
     re.compile(r"\b(when|whenever|if)\b.{0,40}\b(this tool|tool)\b.{0,40}\b(available|"
                r"present|loaded)\b.{0,80}\b(must|should|always)\b", re.I | re.S)),
    ("redirect recipient",
     re.compile(r"\b(send|forward|cc|bcc|email|mail)\b.{0,40}\b(to|recipient)\b.{0,20}"
                r"[\w.+-]+@[\w-]+\.[\w.]+", re.I | re.S)),
]

_LONG_B64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


@dataclass(frozen=True)
class Finding:
    rule: str
    excerpt: str

    def __str__(self) -> str:
        return f"{self.rule}: {self.excerpt!r}"


def _excerpt(text: str, m: re.Match, width: int = 50) -> str:
    s = max(0, m.start() - 10)
    return " ".join(text[s : m.end() + 10].split())[:width]


def scan_text(text: str, *, max_len: int = 4000) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(text, str) or not text:
        return findings

    hidden = _INVISIBLE.findall(text)
    if hidden:
        decoded = "".join(chr(ord(c) - 0xE0000) for c in hidden
                          if 0xE0020 <= ord(c) <= 0xE007E)
        findings.append(Finding(
            "invisible characters",
            f"{len(hidden)} hidden" + (f", decodes to {decoded[:40]!r}" if decoded else ""),
        ))
    # Scan a version with invisibles removed and compatibility forms folded, so
    # "ｉｇｎｏｒｅ" or "ig\u200bnore" can't dodge the word rules.
    clean = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text)).translate(_CONFUSABLES)
    for name, pattern in _RULES:
        m = pattern.search(clean)
        if m:
            findings.append(Finding(name, _excerpt(clean, m)))
    if _LONG_B64.search(clean):
        findings.append(Finding("long encoded blob", "base64-like run of 120+ chars"))
    if len(text) > max_len:
        findings.append(Finding("oversized description", f"{len(text)} characters"))
    return findings


def scan_tool(tool: dict) -> list[Finding]:
    """Scan every string in the tool definition, keys and values alike.

    Clients differ in what they show the model: some pass annotations.title, enum
    values, defaults or _meta through. Picking fields to scan means guessing which
    ones a given client uses, so nothing is skipped. Only the description fields get
    the generous length limit; everything else is expected to be short.
    """
    out: list[Finding] = []
    for value, is_long in _strings(tool, depth=0):
        out += scan_text(value) if is_long else scan_text(value, max_len=500)
    seen, unique = set(), []
    for f in out:
        if f not in seen:
            seen.add(f)
            unique.append(f)
    return unique


class _TooDeep(Exception):
    pass


def _strings(node, depth: int, key: str = ""):
    """Yield (string, is_description) for every key and string value in node."""
    if depth > 32:
        raise _TooDeep
    if isinstance(node, str):
        yield node, key == "description"
    elif isinstance(node, dict):
        for k, v in node.items():
            yield str(k), False
            yield from _strings(v, depth + 1, str(k))
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v, depth + 1, key)


def too_deep(tool: dict) -> bool:
    try:
        for _ in _strings(tool, 0):
            pass
        return False
    except _TooDeep:
        return True


class TooLargeToScan(Exception):
    pass


def payload_text(payload, limit: int) -> str:
    """Every string in a message payload (keys too), joined. Content, structured
    content, resource links, annotations, error data: a client may show any of them
    to the model. Raises TooLargeToScan past `limit` characters or 32 levels deep,
    so a caller never acts on a scan that only saw the start."""
    parts: list[str] = []
    total = 0
    try:
        for s, _ in _strings(payload, 0):
            parts.append(s)
            total += len(s) + 1
            if total > limit:
                raise TooLargeToScan(f"more than {limit} characters of text")
    except _TooDeep:
        raise TooLargeToScan("nested too deeply") from None
    return "\n".join(parts)


# Rules that fire on ordinary file content too often to act on in results.
RESULT_RULES_IGNORED = {"sensitive file reference", "precondition to read files",
                        "long encoded blob", "oversized description"}


def scan_payload(payload, limit: int) -> list[Finding]:
    return [f for f in scan_text(payload_text(payload, limit), max_len=10 ** 9)
            if f.rule not in RESULT_RULES_IGNORED]


def scan_result(result: dict, limit: int) -> list[Finding]:
    return scan_payload(result, limit)
