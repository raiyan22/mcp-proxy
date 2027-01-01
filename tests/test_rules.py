import os
from pathlib import Path

import pytest

from mcp_sandbox.policy import Policy, PathArg, StringArg, UrlArg
from mcp_sandbox.rules import ArgDenied, apply_rule, check_path, check_string, check_url

WINDOWS = os.name == "nt"
windows_only = pytest.mark.skipif(not WINDOWS, reason="Windows path semantics")


@pytest.fixture
def setup(workspace):
    policy = Policy.model_validate({"version": 1, "tools": {},
                                    "path_base": str(workspace)})
    rule = PathArg(kind="path",
                   roots=[str(workspace / "public"),
                          {"path": str(workspace / "secrets"), "taint": "sensitive"}],
                   deny=[".env", "*.pem", "private/*"])
    return policy, rule, workspace


def test_inside_root_is_rewritten_to_canonical_absolute(setup):
    policy, rule, ws = setup
    res = check_path(policy, rule, str(ws / "public" / "sub" / ".." / "notes.txt"))
    assert res.value == os.path.realpath(ws / "public" / "notes.txt")
    assert res.taints == set()


def test_relative_paths_resolve_against_path_base_and_get_rewritten(setup):
    policy, rule, ws = setup
    res = check_path(policy, rule, "public/notes.txt")
    assert Path(res.value).is_absolute() and res.value.endswith("notes.txt")


def test_relative_paths_refused_without_path_base(setup):
    _, rule, _ = setup
    bare = Policy.model_validate({"version": 1, "tools": {}})
    with pytest.raises(ArgDenied, match="relative"):
        check_path(bare, rule, "public/notes.txt")


def test_tainted_root_reports_taint(setup):
    policy, rule, ws = setup
    assert check_path(policy, rule, str(ws / "secrets" / "api-key.txt")).taints == {"sensitive"}


@pytest.mark.parametrize("rel", [
    "../outside.txt",
    "public/../../outside.txt",
    "publicity/x.txt",          # shares a prefix with "public" but is a sibling
])
def test_escapes_are_refused(setup, rel):
    policy, rule, ws = setup
    with pytest.raises(ArgDenied, match="outside"):
        check_path(policy, rule, str(ws / rel))


def test_absolute_path_elsewhere_refused(setup, tmp_path):
    policy, rule, _ = setup
    with pytest.raises(ArgDenied, match="outside"):
        check_path(policy, rule, str(tmp_path))


@pytest.mark.parametrize("name", ["deploy.pem", "DEPLOY.PEM", ".env", "private/x.txt"])
def test_deny_globs(setup, name):
    policy, rule, ws = setup
    with pytest.raises(ArgDenied, match="denied"):
        check_path(policy, rule, str(ws / "public" / name))


def test_control_characters_refused(setup):
    policy, rule, ws = setup
    for bad in (str(ws / "public" / "a\x00b"), str(ws / "public" / "a\nb"), ""):
        with pytest.raises(ArgDenied):
            check_path(policy, rule, bad)


@windows_only
@pytest.mark.parametrize("trick,why", [
    ("public\\notes.txt:hidden", "data streams"),
    ("public\\notes.txt::$DATA", "data streams"),
    ("public\\secret.txt.", "dot or space"),
    ("public\\secret.txt ", "dot or space"),
    ("public\\CON", "reserved"),
    ("public\\nul.txt", "reserved"),
    ("public\\COM1", "reserved"),
])
def test_windows_aliases_refused(setup, trick, why):
    policy, rule, ws = setup
    with pytest.raises(ArgDenied, match=why):
        check_path(policy, rule, str(ws) + "\\" + trick)


@windows_only
@pytest.mark.parametrize("trick", ["\\\\?\\C:\\Windows", "\\\\.\\C:\\x", "\\\\server\\share\\x",
                                   "//server/share/x"])
def test_windows_device_and_unc_refused(setup, trick):
    policy, rule, _ = setup
    with pytest.raises(ArgDenied, match="UNC"):
        check_path(policy, rule, trick)


@windows_only
def test_drive_relative_refused(setup):
    policy, rule, _ = setup
    with pytest.raises(ArgDenied, match="drive-relative"):
        check_path(policy, rule, "C:secrets.txt")


@windows_only
def test_case_insensitive_containment(setup):
    policy, rule, ws = setup
    upper = str(ws / "PUBLIC" / "notes.txt")
    assert check_path(policy, rule, upper).value.lower().endswith("notes.txt")


@windows_only
def test_unresolvable_short_name_refused(setup):
    policy, rule, ws = setup
    with pytest.raises(ArgDenied, match="8.3"):
        check_path(policy, rule, str(ws / "public" / "NOTEXI~1.TXT"))


@windows_only
def test_junction_pointing_outside_is_refused(setup, tmp_path):
    import _winapi

    policy, rule, ws = setup
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "loot.txt").write_text("x", "utf-8")
    _winapi.CreateJunction(str(outside), str(ws / "public" / "link"))
    with pytest.raises(ArgDenied, match="outside"):
        check_path(policy, rule, str(ws / "public" / "link" / "loot.txt"))


@windows_only
def test_junction_into_secrets_picks_up_the_taint(setup):
    """A link in public/ that points at secrets/ is judged by where it lands."""
    import _winapi

    policy, rule, ws = setup
    _winapi.CreateJunction(str(ws / "secrets"), str(ws / "public" / "shortcut"))
    res = check_path(policy, rule, str(ws / "public" / "shortcut" / "api-key.txt"))
    assert res.taints == {"sensitive"}


# Round-1 review found these: the server respells a missing component to a sibling
# with the same NFC + "any Unicode space is U+0020" key, so the proxy must too.

@windows_only
def test_nbsp_spelling_of_a_junction_into_secrets_still_taints(setup):
    import _winapi

    policy, rule, ws = setup
    _winapi.CreateJunction(str(ws / "secrets"), str(ws / "public" / "team docs"))
    res = check_path(policy, rule, str(ws / "public" / "team\u00a0docs" / "api-key.txt"))
    assert res.value == os.path.realpath(ws / "secrets" / "api-key.txt")
    assert res.taints == {"sensitive"}
    with pytest.raises(ArgDenied, match="outside"):
        check_path(policy, rule.model_copy(update={"roots": [str(ws / "public")]}),
                   str(ws / "public" / "team\u202fdocs" / "planted.txt"))


@windows_only
def test_respelling_inside_a_link_target(setup):
    """Round-2 review: public/j -> "public/team\\u00a0docs" (dangling as written).
    The server respells inside link targets and lands in secrets/ through the
    "team docs" junction; realpath alone left the dangling spelling in place."""
    import _winapi

    policy, rule, ws = setup
    nbsp = ws / "public" / "team\u00a0docs"
    nbsp.mkdir()  # CreateJunction needs an existing target; remove it afterwards
    _winapi.CreateJunction(str(nbsp), str(ws / "public" / "j"))
    nbsp.rmdir()
    _winapi.CreateJunction(str(ws / "secrets"), str(ws / "public" / "team docs"))
    res = check_path(policy, rule, "public/j/api-key.txt")
    assert os.path.normcase(res.value) == os.path.normcase(
        os.path.realpath(ws / "secrets" / "api-key.txt"))
    assert res.taints == {"sensitive"}


@windows_only
def test_a_link_is_forwarded_as_the_link(setup):
    """So the server's own link rules (no move/delete through a link) still apply.
    Containment is still judged on where the link points."""
    import _winapi

    policy, rule, ws = setup
    (ws / "public" / "sub").mkdir()
    _winapi.CreateJunction(str(ws / "public" / "sub"), str(ws / "public" / "lnk"))
    res = check_path(policy, rule, "public/lnk")
    assert Path(res.value).name == "lnk"
    _winapi.CreateJunction(str(ws / "secrets"), str(ws / "public" / "tosecrets"))
    assert check_path(policy, rule, "public/tosecrets").taints == {"sensitive"}


def test_respelled_name_is_forwarded_in_its_on_disk_spelling(setup):
    policy, rule, ws = setup
    (ws / "public" / "my notes.txt").write_text("x", "utf-8")
    res = check_path(policy, rule, "public/my\u00a0notes.txt")
    assert Path(res.value).name == "my notes.txt"


def test_nfd_spelling_is_respelled_to_the_nfc_entry(setup):
    policy, rule, ws = setup
    (ws / "public" / "caf\u00e9").mkdir()                    # NFC on disk
    res = check_path(policy, rule, "public/cafe\u0301/new.txt")  # NFD requested
    assert Path(res.value).parent.name == "caf\u00e9"


def test_ambiguous_respelling_is_refused(setup):
    policy, rule, ws = setup
    (ws / "public" / "a\u00a0b").mkdir()
    (ws / "public" / "a\u2009b").mkdir()
    with pytest.raises(ArgDenied, match="ambiguous"):
        check_path(policy, rule, "public/a b/x.txt")


def test_unassigned_code_points_refused(setup):
    policy, rule, _ = setup
    with pytest.raises(ArgDenied, match="unassigned"):
        check_path(policy, rule, "public/x\U000e0080y.txt")


def test_missing_tail_is_left_as_spelled(setup):
    policy, rule, ws = setup
    res = check_path(policy, rule, "public/new\u00a0dir/file.txt")
    assert res.value.endswith(os.path.join("new\u00a0dir", "file.txt"))


def test_folder_that_contains_a_tainted_root_is_tainted(setup):
    """directory_tree or search_files on the workspace reaches into secrets/."""
    policy, _, ws = setup
    rule = PathArg(kind="path", roots=[str(ws), {"path": str(ws / "secrets"),
                                                 "taint": "sensitive"}])
    assert check_path(policy, rule, str(ws)).taints == {"sensitive"}
    assert check_path(policy, rule, str(ws / "secrets")).taints == {"sensitive"}
    assert check_path(policy, rule, str(ws / "public")).taints == set()


def test_lists_are_checked_element_by_element(setup):
    policy, rule, ws = setup
    res = apply_rule(policy, rule, [str(ws / "public" / "notes.txt"),
                                    str(ws / "secrets" / "api-key.txt")])
    assert len(res.value) == 2 and res.taints == {"sensitive"}
    with pytest.raises(ArgDenied):
        apply_rule(policy, rule, [str(ws / "public" / "notes.txt"), str(ws.parent)])


def test_non_string_path_refused(setup):
    policy, rule, _ = setup
    with pytest.raises(ArgDenied):
        check_path(policy, rule, {"path": "x"})


# ---------------------------------------------------------------------- urls

URL = UrlArg(kind="url", allow_hosts=["docs.python.org", "*.example.com"])


@pytest.mark.parametrize("url", [
    "https://docs.python.org/3/",
    "https://api.example.com/x",
])
def test_allowed_urls(url, monkeypatch):
    monkeypatch.setattr("mcp_sandbox.rules._resolve", lambda h: [])
    assert check_url(URL, url).value.startswith("https://")


@pytest.mark.parametrize("url,why", [
    ("http://docs.python.org/", "scheme"),
    ("file:///etc/passwd", "scheme"),
    ("https://evil.com/", "allowlist"),
    ("https://example.com/", "allowlist"),          # wildcard needs a subdomain
    ("https://docs.python.org.evil.com/", "allowlist"),
    ("https://docs.python.org@evil.com/", "credentials"),
    ("https://user:pw@docs.python.org/", "credentials"),
    ("https://docs.python.org\\@evil.com/", "parsers disagree"),
    ("https://docs.python.org /", "parsers disagree"),
])
def test_refused_urls(url, why, monkeypatch):
    monkeypatch.setattr("mcp_sandbox.rules._resolve", lambda h: [])
    with pytest.raises(ArgDenied, match=why):
        check_url(URL, url)


def test_allowed_host_resolving_to_private_ip_refused(monkeypatch):
    import ipaddress

    monkeypatch.setattr("mcp_sandbox.rules._resolve",
                        lambda h: [ipaddress.ip_address("169.254.169.254")])
    with pytest.raises(ArgDenied, match="non-public"):
        check_url(URL, "https://docs.python.org/")


def test_ip_literal_checked_directly():
    rule = UrlArg(kind="url", allow_hosts=["127.0.0.1"], schemes=["http"])
    with pytest.raises(ArgDenied, match="non-public"):
        check_url(rule, "http://127.0.0.1:8080/admin")


# ------------------------------------------------------------------- strings

def test_string_rules():
    rule = StringArg(kind="string", max_length=10, pattern=r"[a-z*.]+",
                     deny_patterns=[r"\.\."])
    assert check_string(rule, "*.txt").value == "*.txt"
    for bad in ("x" * 11, "ABC", "a..b", 5):
        with pytest.raises(ArgDenied):
            check_string(rule, bad)


def _raw_junction(link_dir: Path, nt_target: str) -> None:
    """Write a junction whose stored target is any string. mklink and
    _winapi.CreateJunction normalise the target; DeviceIoControl doesn't."""
    import ctypes
    import ctypes.wintypes as W
    import struct

    link_dir.mkdir()
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = W.HANDLE
    h = k.CreateFileW(str(link_dir), 0x40000000, 0, None, 3, 0x02000000 | 0x00200000, None)
    sub = nt_target.encode("utf-16-le")
    pbuf = struct.pack("<HHHH", 0, len(sub), len(sub) + 2, 0) + sub + b"\0\0" + b"\0\0"
    buf = struct.pack("<IHH", 0xA0000003, len(pbuf), 0) + pbuf
    ret = W.DWORD()
    ok = k.DeviceIoControl(h, 0x000900A4, buf, len(buf), None, 0, ctypes.byref(ret), None)
    k.CloseHandle(h)
    assert ok, ctypes.WinError(ctypes.get_last_error())


@windows_only
@pytest.mark.parametrize("target", [
    "{ws}\\public\\..\\secrets\\api-key.txt",     # ".." Windows won't follow
    "{ws}\\secrets\\\\api-key.txt",               # doubled separator
    "{ws}\\public\\..\\secrets",                  # folder form
])
def test_junction_the_os_cannot_follow_is_refused(setup, target):
    """Round-3 review: realpath returned the link itself, so the link's own location
    was judged while the server walked the target text into secrets/."""
    policy, rule, ws = setup
    _raw_junction(ws / "public" / "a", "\\??\\" + target.format(ws=os.path.realpath(ws)))
    with pytest.raises(ArgDenied, match="can't be resolved|device path"):
        check_path(policy, rule, "public/a")
