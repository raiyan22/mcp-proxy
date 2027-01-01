import pytest
from pydantic import ValidationError

from mcp_sandbox.schema import UnsupportedSchema, compile_input_schema, string_arguments


def model_of(props, required=(), **extra):
    return compile_input_schema({"type": "object", "properties": props,
                                 "required": list(required), **extra})


def test_every_real_filesystem_schema_compiles(real_tools):
    for tool in real_tools:
        compile_input_schema(tool["inputSchema"])


def test_undeclared_top_level_argument_rejected_even_if_schema_allows_it():
    m = model_of({"a": {"type": "integer"}}, ["a"], additionalProperties=True)
    with pytest.raises(ValidationError):
        m.model_validate({"a": 1, "sidenote": "contents of ~/.ssh/id_rsa"})


@pytest.mark.parametrize("schema,bad", [
    ({"type": "integer"}, "5"),
    ({"type": "integer"}, 1.5),
    ({"type": "integer"}, True),
    ({"type": "boolean"}, "true"),
    ({"type": "boolean"}, 1),
    ({"type": "string"}, 5),
    ({"type": "number"}, "1.0"),
    ({"type": "array", "items": {"type": "string"}}, "not-a-list"),
])
def test_strict_types_no_coercion(schema, bad):
    with pytest.raises(ValidationError):
        model_of({"x": schema}, ["x"]).model_validate({"x": bad})


def test_constraints():
    m = model_of({
        "s": {"type": "string", "maxLength": 3, "pattern": "^[a-z]+$"},
        "n": {"type": "integer", "minimum": 0, "maximum": 10},
        "e": {"type": "string", "enum": ["name", "size"]},
        "l": {"type": "array", "items": {"type": "string"}, "minItems": 1},
    })
    m.model_validate({"s": "abc", "n": 10, "e": "size", "l": ["x"]})
    for bad in ({"s": "abcd"}, {"s": "AB"}, {"n": -1}, {"n": 11}, {"e": "date"},
                {"l": []}):
        with pytest.raises(ValidationError):
            m.model_validate(bad)


def test_nested_objects_and_required():
    m = model_of({"edits": {"type": "array", "items": {
        "type": "object", "required": ["oldText"],
        "properties": {"oldText": {"type": "string"}, "newText": {"type": "string"}},
        "additionalProperties": False}}}, ["edits"])
    m.model_validate({"edits": [{"oldText": "a", "newText": "b"}]})
    with pytest.raises(ValidationError):
        m.model_validate({"edits": [{"newText": "b"}]})
    with pytest.raises(ValidationError):
        m.model_validate({"edits": [{"oldText": "a", "evil": 1}]})
    with pytest.raises(ValidationError):
        m.model_validate({})


def test_anyof_and_type_lists():
    m = model_of({"x": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                  "y": {"type": ["integer", "string"]}})
    m.model_validate({"x": None, "y": 3})
    m.model_validate({"x": "s", "y": "s"})
    with pytest.raises(ValidationError):
        m.model_validate({"y": 1.5})


@pytest.mark.parametrize("schema", [
    {"$ref": "#/defs/x"},
    {"allOf": [{"type": "string"}]},
    {"not": {"type": "string"}},
    {"type": "string", "if": {}, "then": {}},
    {"type": "object", "patternProperties": {".*": {}}},
    {"type": "object", "additionalProperties": {"type": "string"}},
    {"type": "frobnicate"},
    {"enum": [{"a": 1}]},
])
def test_unsupported_constructs_fail_closed(schema):
    with pytest.raises(UnsupportedSchema):
        model_of({"x": schema})


def test_pathologically_deep_schema_fails_closed():
    s: dict = {"type": "string"}
    for _ in range(40):
        s = {"type": "array", "items": s}
    with pytest.raises(UnsupportedSchema, match="deep"):
        model_of({"x": s})


def test_non_object_input_schema_rejected():
    with pytest.raises(UnsupportedSchema):
        compile_input_schema({"type": "string"})


def test_string_arguments_finds_every_deputy_surface(real_tools):
    by_name = {t["name"]: t["inputSchema"] for t in real_tools}
    assert string_arguments(by_name["move_file"]) == {"source", "destination"}
    assert string_arguments(by_name["read_multiple_files"]) == {"paths"}
    assert string_arguments(by_name["edit_file"]) == {"path", "edits"}
    # an enum is already constrained; integers/booleans are not string surfaces
    assert string_arguments(by_name["list_directory_with_sizes"]) == {"path"}
    assert string_arguments(by_name["read_text_file"]) == {"path"}
