import json

import pytest

from mcp_sandbox import jsonrpc as rpc


def ok(**kw):
    return json.dumps({"jsonrpc": "2.0", **kw})


def test_parses_request_notification_response():
    assert rpc.is_request(rpc.parse_line(ok(id=1, method="ping")))
    assert rpc.is_notification(rpc.parse_line(ok(method="notifications/initialized")))
    assert rpc.is_response(rpc.parse_line(ok(id=1, result={})))


@pytest.mark.parametrize("line,why", [
    ('{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}', "duplicate"),
    ('[{"jsonrpc":"2.0","id":1,"method":"ping"}]', "batch"),
    ('"just a string"', "object"),
    ('{"jsonrpc":"1.0","id":1,"method":"ping"}', "2.0"),
    ('{"jsonrpc":"2.0","id":1.5,"method":"ping"}', "id"),
    ('{"jsonrpc":"2.0","id":true,"method":"ping"}', "id"),
    ('{"jsonrpc":"2.0","id":1,"method":""}', "method"),
    ('{"jsonrpc":"2.0","id":1,"method":"x","params":"str"}', "params"),
    ('{"jsonrpc":"2.0","id":1,"result":{},"error":{}}', "exactly one"),
    ('{"jsonrpc":"2.0","result":{}}', "without id"),
    ('{"jsonrpc":"2.0","id":1,"method":"x","params":{"n":NaN}}', "constant"),
    ('{"jsonrpc":"2.0","id":1,"method":"x","params":{"s":"\\ud800"}}', "surrogate"),
    ('{"jsonrpc":"2.0","id":1,"method":"x"', "invalid JSON"),
    ('{"jsonrpc":"2.0"}', "neither"),
])
def test_rejects_ambiguous_or_malformed(line, why):
    with pytest.raises(rpc.FramingError, match=why):
        rpc.parse_line(line)


def test_nested_duplicate_keys_rejected():
    line = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":'
            '{"name":"read","arguments":{"path":"a","path":"b"}}}')
    with pytest.raises(rpc.FramingError, match="duplicate"):
        rpc.parse_line(line)


def test_size_limit():
    big = ok(id=1, method="x", params={"s": "a" * 5000})
    with pytest.raises(rpc.FramingError, match="over"):
        rpc.parse_line(big, max_bytes=1024)


def test_invalid_utf8_rejected():
    with pytest.raises(rpc.FramingError, match="UTF-8"):
        rpc.parse_line(b'{"jsonrpc":"2.0","id":1,"method":"\xff"}')


def test_framing_error_keeps_id_when_known():
    with pytest.raises(rpc.FramingError) as exc:
        rpc.parse_line('{"jsonrpc":"2.0","id":7,"method":"x","params":3}')
    assert exc.value.msg_id == 7


def test_encode_is_single_line_and_round_trips():
    msg = {"jsonrpc": "2.0", "id": 1, "result": {"text": "a\nb", "u": "é"}}
    line = rpc.encode(msg)
    assert "\n" not in line and rpc.parse_line(line) == msg


def test_integer_ids_beyond_2_53_are_refused():
    import json as _j
    from mcp_sandbox.jsonrpc import FramingError, parse_line
    with pytest.raises(FramingError, match="representable"):
        parse_line(_j.dumps({"jsonrpc": "2.0", "id": 2 ** 53, "method": "ping"}), 10_000)
    parse_line(_j.dumps({"jsonrpc": "2.0", "id": 2 ** 53 - 1, "method": "ping"}), 10_000)
