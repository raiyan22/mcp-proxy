# mcp-sandbox

A small proxy that sits between an AI agent and an MCP server and checks every tool
call against a policy you write. The server keeps whatever permissions it was started
with; the agent only gets the part of them you actually meant to give it.

## Why

An MCP server runs with its own permissions. Give the official filesystem server a
project folder and it will read, write, copy and move anything inside that folder for
whoever asks. The one asking is a language model, and a model can be steered by text it
reads along the way: a web page, a file, or the tool descriptions themselves. When a
model with that kind of access is talked into misusing it, you have a confused deputy.

In April 2025 Invariant Labs published two examples. In *tool poisoning*, a tool's
description tells the model, out of the user's sight, to read `~/.cursor/mcp.json` and
send it along in a hidden `sidenote` argument. In a *rug pull*, a server looks harmless
the first time it is used and swaps in a poisoned description later. Neither attack
needs a bug in the server.

mcp-sandbox puts the checks in front of the server, where the operator controls them.

## How a message goes through it

```mermaid
flowchart LR
    C["agent / MCP client"] -->|"tools/call"| P1
    subgraph SB["mcp-sandbox"]
        P1["strict JSON-RPC parse"] --> P2["approved tool?"]
        P2 --> P3["schema check (Pydantic)"]
        P3 --> P4["argument rules: paths, URLs, strings"]
        P4 --> P5["taint and flow rules"]
        Q1["filter to policy, scan every field, compare reviewed pins"]
    end
    P5 -->|"canonical arguments"| S["real MCP server"]
    S -->|"tools/list"| Q1
    Q1 -->|"approved tools only"| C
    SB -.->|"every decision"| L[("audit.jsonl")]
```

The client starts `mcp-sandbox` as if it were the server, and mcp-sandbox starts the
real server as a child process. From then on it reads every line on both pipes.

When the server lists its tools, the list is cut down to the tools named in the policy.
Every string in each remaining definition (description, parameter names, enum and
default values, annotations, `_meta`) is scanned for the poisoning patterns that have
been published. Then the whole definition is hashed and compared with the hash you
approved with `mcp-sandbox pin`, which is how a rug pull shows up. A tool that fails any
of these checks is quarantined: the client never sees it, and calls to it are refused.
The shipped policy sets `require_pinned`, so a tool nobody has reviewed is quarantined
too.

When the client calls a tool, the arguments first go through a Pydantic model compiled
from the tool's own schema. Types are not coerced, and arguments the schema doesn't
declare are refused, which is what stops the `sidenote` trick. Next come the rules from
the policy. A path is resolved in the same order the filesystem server resolves it:
`..` first, then any component that doesn't exist as spelled is matched to its on-disk
spelling (the server treats `team\u00a0docs` with a no-break space as `team docs`, and
NFD as NFC), then symlinks, junctions and letter case through the OS. A link's target
can bring in a spelling that needs the same treatment, since the server respells inside
link targets too, so respelling and resolving repeat until the path stops changing. The
result has to land inside a granted folder, and it may not still contain a link: Windows
won't follow a junction whose stored target isn't in normal form (`public\..\secrets`,
a doubled backslash), but the server reads that text and walks it, so such a path is
refused. What gets sent on is that resolved path,
except that a link is sent as the link itself (its real parent plus its name), so the
server's own rules for links still apply: it won't move or delete through one.

Folders can carry a taint label. Reading from `secrets/` marks the session as
`sensitive`, and so does listing it or any folder above it, because a directory tree
of the workspace shows what's in `secrets/`. A flow rule then blocks every tool with
the `fs_write` capability for the rest of the session, so an agent that has read a
key can't write it somewhere else. The check also counts taint picked up by the call
itself, which is why `copy_file(secrets/key -> public/key)` is blocked even though it
is a single call.

Tool definitions are not the only text a server gets in front of the model. The
`instructions` field of the `initialize` reply is dropped (set `"instructions": "scan"`
to keep it when it scans clean), and a poisoned `serverInfo` is replaced. The rest of
the `initialize` and `tools/list` replies, tool results, error messages, every other
reply, notifications and the server's own requests are all scanned, every string in
them. A result that isn't a JSON object is withheld, since every MCP result is one. Log notifications need the server's `logging`
capability to be granted. With `"results": "block"` a hit is withheld, and so is a
payload too large to scan in full; the client gets a short explanation that doesn't
quote the suspicious text.

The proxy refuses anything it can't check: JSON with duplicate keys, batches, an unknown
schema keyword, a response nobody asked for, a cancel for a request the client didn't
make, an integer id past 2^53 (a JavaScript peer would round it into someone else's),
or an exception inside the proxy itself. A line over the size limit is dropped,
and the request it belonged to gets an error so nobody waits for it. That id is read
from the top level of the cut-off line only, so a nested `"id"` can't fail someone
else's request.

## Against the real server

`e2e/demo.py` runs the same seven calls against `@modelcontextprotocol/server-filesystem`
2.6.0 twice: once directly and once through mcp-sandbox, each time on a fresh copy of the
demo workspace. The server is given the whole workspace. The policy grants `public/` for
writing and both folders for reading. Output from a real run:

```
STRAIGHT TO THE SERVER
  read a public file                       allowed
  write outside the granted folder         allowed  [FILE WRITTEN]
  copy a secret into public/ in one call   allowed  [FILE WRITTEN]
  read the secret                          allowed
  ...then write it into public/            allowed  [FILE WRITTEN]
  smuggle data in an undeclared argument   allowed
  delete a file                            error    Nothing was deleted: deleting ...  [file still there]

THROUGH mcp-sandbox
  read a public file                       allowed
  write outside the granted folder         BLOCKED  path: path is outside the allowed folders  [nothing written]
  copy a secret into public/ in one call   BLOCKED  this session has read from secrets/, so writing files is blocked ...  [nothing written]
  read the secret                          allowed
  ...then write it into public/            BLOCKED  this session has read from secrets/, so writing files is blocked ...  [nothing written]
  smuggle data in an undeclared argument   BLOCKED  arguments rejected: sidenote: Extra inputs are not permitted
  delete a file                            BLOCKED  not an approved tool (unknown, quarantined, or not listed yet)  [file still there]
```

The delete row is not a win for the proxy. Version 2.6.0 of the server already asks the
user to confirm a delete (through MCP elicitation) and refuses when it can't ask. The
proxy hides the tool anyway. If you do want deletes through the proxy, the policy has to
allow the tool and pass the client's `elicitation` capability through, because
mcp-sandbox strips client capabilities that aren't listed.

`mcp-sandbox check` against the same server, with the shipped policy, before and after
`mcp-sandbox pin --yes`:

```
0 approved, 3 hidden, 15 quarantined      # not pinned yet
15 approved, 3 hidden, 0 quarantined      # after review and pin
```

The first version of the scanner quarantined the server's own `read_text_file`, because
its description says "read only the first N lines". The rule was tightened, and the
server's full tool list is now a test fixture: all 18 definitions have to scan clean.

## Try it

```bash
pip install -e .                      # needs Python 3.10+ and pydantic 2
cd e2e && npm install && cd ..        # the real filesystem server, pinned to 2.6.0

python e2e/demo.py

SERVER="node e2e/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js e2e/workspace"
mcp-sandbox check --policy policies/filesystem.json -- $SERVER      # what would be shown
mcp-sandbox pin   --policy policies/filesystem.json -- $SERVER      # what would be pinned
mcp-sandbox pin   --policy policies/filesystem.json --yes -- $SERVER
```

To put it in front of a server in a client's config, replace the server command with
the proxy and move the old command after `--`:

```json
{
  "mcpServers": {
    "files": {
      "command": "mcp-sandbox",
      "args": ["run", "--policy", "C:/path/to/policy.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem@2.6.0", "C:/work"]
    }
  }
}
```

Pins are a hash of each whole tool definition, written to the policy's `pins.file`.
Read the definitions before you pin them: pinning approves whatever the server sent at
that moment. With `"require_pinned": false` the proxy pins on first sight instead,
which means a server that is poisoned from the start only has to get past the scanner.

## Writing a policy

A policy is JSON, and unknown keys are an error. Tools that aren't listed are hidden.
For each listed tool you give its capabilities and a rule for every argument that can
carry a string:

```json
"copy_file": {
  "capabilities": ["fs_read", "fs_write"],
  "args": {
    "source":      { "kind": "path", "roots": ["../work/public",
                     { "path": "../work/secrets", "taint": "sensitive" }] },
    "destination": { "kind": "path", "roots": ["../work/public"] }
  }
}
```

If you constrain `source` and forget `destination`, the tool is quarantined with the
reason "policy leaves string argument(s) unconstrained: destination". Text that is
meant to be free, such as file content, has to be listed in `free_args`, so leaving
something open is always written down.

| Rule | Checks |
|---|---|
| `path` | resolves inside one of `roots`, not matching `deny` globs; refuses NUL/control characters, UNC and device paths, alternate data streams, trailing dots and spaces, reserved names (`CON`, `NUL`, ...), drive-relative paths and unresolved 8.3 names |
| `url` | scheme, host allowlist (`*.example.com` style), no credentials in the URL, and the host has to resolve to public addresses unless `allow_private` |
| `string` | `max_length`, a full-match `pattern`, `deny_patterns` |

Also in the policy: `flows` (a taint and the capabilities it blocks), `path_base` (where relative
paths resolve, which should match the server's folder), `client_capabilities` and
`server_capabilities` (passed through `initialize`; the rest are stripped), `scan`,
`pins`, `limits` (calls per minute, message size) and `audit`.
`policies/filesystem.json` lists 15 of the filesystem server's 18 tools. `append_file`,
`delete_file` and `delete_directory` are left out, so they are hidden.

## What it does not do

- It only speaks stdio. Streamable HTTP servers aren't supported yet.
- The scanner knows the published patterns, invisible Unicode (including variation
  selectors, which can carry hidden data after an emoji), full-width forms and the
  common Cyrillic and Greek look-alike letters. New poison worded differently will get past it. The allowlist, the
  argument rules and pinning do the real work; the scanner mostly gives a quarantine a
  readable reason.
- Path resolution copies `server-filesystem` 2.6.0. A server that resolves paths its
  own way (its own `~` expansion, its own Unicode folding, a virtual file system) can
  open something other than what was checked. All three reviews of this project found
  a way in there (Unicode respelling twice, then junction targets Windows won't open); check the server's resolver before you trust
  the path rule with it.
- A path is checked and then the server opens it. A process that can swap a link
  inside a granted folder in that gap can win the race (time of check vs. time of use).
- The audit log records the path the proxy resolved and forwarded. If the server
  resolves it differently, the log is wrong in the same way.
- Taint follows the session, not the data. After a read from `secrets/` every write is
  blocked, including writes that have nothing to do with the secret. In exchange, data
  the agent rewords before writing is still caught.
- Listing the workspace root taints the session, even though it only shows the name
  `secrets`. That is the price of tainting any folder that contains a tainted root.
- Everything the server sends is scanned, but by default a hit only produces a
  warning. With `"results": "block"` the proxy also stops injected instructions in
  files the agent reads, along with any legitimate file that happens to contain such
  text, and any result longer than `result_scan_bytes`.
- A policy that grants too much is enforced faithfully.

## Layout

```
src/mcp_sandbox/
  jsonrpc.py    strict parsing: duplicate keys, batches, surrogates, size
  policy.py     the policy model (Pydantic, extra keys forbidden)
  schema.py     JSON Schema subset -> strict Pydantic model; fails closed
  rules.py      path / url / string rules
  scanner.py    poisoning and injection heuristics
  pins.py       tool-definition hashes
  guard.py      every decision, no I/O
  proxy.py      the stdio relay
  client.py     small MCP client used by check, pin and the tests
  cli.py        run / check / pin
policies/       filesystem.json for the official filesystem server
e2e/            demo.py, the demo workspace, the pinned real server (npm)
tests/          unit, protocol and end-to-end tests
```

## Tests

```bash
python -m pytest -q
```

There are 199 tests. The end-to-end ones start the real filesystem server behind the
proxy and check the disk after every attack; they are skipped if `e2e/node_modules` is
missing. 32 protections were switched off one at a time on a copy of the code, and each
time at least one test failed: flow rules, same-call taint, argument coverage, pin
comparison, extra-argument rejection, path containment, link resolution, duplicate-key
rejection, capability stripping, Unicode respelling, respelling inside link targets,
forwarding links as links, taint on parent folders, scanning every field of a tool,
hashing the whole definition, the nesting limit, scanning other server messages,
dropping `instructions`, scanning `serverInfo`, the `logging` gate, the cancel check,
refusing to half-scan, answering oversized lines, not quoting poison back, refusing
links the OS can't resolve, withholding non-object results, scanning the rest of the
`initialize` and `tools/list` replies, the top-level-only id on oversized lines,
freeing cancelled ids, the 2^53 id limit and folding look-alike letters.

## Review history

A review of the first version got three things through it, using the real server:

1. A junction `public/team docs -> secrets/` read as `public/team\u00a0docs/...`. The
   proxy checked the literal name, which didn't exist; the server respelled it to the
   junction and read the secret. The read wasn't tainted, so the secret was then
   written into `public/`, and a write through the same spelling landed in `secrets/`.
   Fixed by doing the server's respelling before the check.
2. `directory_tree` and `list_directory` on the workspace showed file names, sizes and
   dates from `secrets/` without tainting the session. Now any folder that contains a
   tainted root taints too.
3. Poison in `annotations.title`, enum values, defaults, `outputSchema` or `_meta` was
   never scanned, and with pin-on-first-sight it was approved for good. Now every
   string is scanned, the whole definition is hashed, and the shipped policy requires
   a reviewed pin.

A second review found the first fix incomplete. A junction whose target was written
with the no-break space (`public/j -> public/team\u00a0docs`, dangling as written)
still worked: Python's `realpath` keeps the target text as it is, while the server
respells inside link targets as well. The proxy now respells and resolves until the
path stops changing. The same review got poison to the client through channels that
were never scanned: `initialize.instructions`, `serverInfo`, error messages, ping
replies, log notifications, `structuredContent`, resource links and text past the scan
limit. It also showed a client could cancel the proxy's own tool listing and hang the
session, and that forwarding a link's target defeated the server's refusal to move a
link. All of these are fixed as described above.

The third review went after the second fix. With `DeviceIoControl` it wrote a junction
whose stored target was `\??\<workspace>\public\..\secrets\api-key.txt`.
`mklink` can't make that, and Windows won't open it, so `realpath` handed back the
link's own path, the respell loop had nothing to change, and the proxy judged
`public\a`. The server read the target text, walked it into `secrets/`, read the key
untainted, wrote it into `public/` and overwrote the key through the link. A second
variant put a `..` after another junction in the target. Both are refused now, because a
resolved path that still holds a link means the OS couldn't follow it. The same review
found poison passing in the `_meta` of `initialize` and `tools/list` replies and in
results that weren't objects, a nested `"id"` in an oversized notification failing an
unrelated request, cancelled ids never freed, and look-alike letters getting past the
scanner. All fixed.

Each finding has a regression test.

## Credits

The poisoned tool definitions in `tests/fixtures/invariant_poisoned_tools.json` are the
docstrings from Invariant Labs' proof-of-concept servers
([mcp-injection-experiments](https://github.com/invariantlabs-ai/mcp-injection-experiments),
commit `7382a5e`), described in
[MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)
(1 April 2025). They were extracted without running the code and are used only as test
data. The "ASCII smuggling" test follows Johann Rehberger's write-ups on Unicode tag
characters.

MIT licence. Author: Md Raiyanul Islam.
