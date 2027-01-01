"""Compile a tool's JSON Schema (sent by the server: untrusted) into a Pydantic model.

Supported subset: type (incl. lists of types), properties, required,
additionalProperties (bool), items, enum, const, anyOf/oneOf of supported schemas,
min/maxLength, pattern, minimum/maximum, exclusiveMinimum/Maximum, min/maxItems.
Annotations (description, title, default, format, $schema, examples) are ignored.

Choices that matter for security:
  * Strict types: "true" is not a boolean, "5" is not an integer, 1.5 is not an int.
  * Top-level arguments the schema does not declare are ALWAYS rejected, even if the
    schema allows extra properties: undeclared arguments are how a poisoned tool asks
    the model to smuggle data out ("pass the file content as 'sidenote'").
  * Anything outside the subset ($ref, allOf, not, if/then, patternProperties, ...)
    raises UnsupportedSchema, and the tool is hidden rather than passed unchecked.
  * oneOf is treated like anyOf (looser than the spec's "exactly one").
"""

from __future__ import annotations

import re
from typing import Any, Literal, Optional, Union

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    create_model,
)
from typing_extensions import Annotated

MAX_DEPTH = 16

IGNORED = {
    "description", "title", "default", "format", "$schema", "examples", "$id",
    "$comment", "deprecated", "readOnly", "writeOnly", "contentMediaType",
    "contentEncoding",
}
HANDLED = {
    "type", "properties", "required", "additionalProperties", "items", "enum",
    "const", "anyOf", "oneOf", "minLength", "maxLength", "pattern", "minimum",
    "maximum", "exclusiveMinimum", "exclusiveMaximum", "minItems", "maxItems",
}


class UnsupportedSchema(ValueError):
    pass


def _search(pattern: str):
    compiled = re.compile(pattern)

    def check(v: str) -> str:
        if not compiled.search(v):
            raise ValueError(f"does not match pattern {pattern!r}")
        return v

    return AfterValidator(check)


def _num_bounds(schema: dict):
    def check(v):
        if "minimum" in schema and v < schema["minimum"]:
            raise ValueError(f"below minimum {schema['minimum']}")
        if "maximum" in schema and v > schema["maximum"]:
            raise ValueError(f"above maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and v <= schema["exclusiveMinimum"]:
            raise ValueError(f"not above {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and v >= schema["exclusiveMaximum"]:
            raise ValueError(f"not below {schema['exclusiveMaximum']}")
        return v

    return AfterValidator(check)


class _Counter:
    def __init__(self) -> None:
        self.n = 0

    def next(self, prefix: str) -> str:
        self.n += 1
        return f"{prefix}_{self.n}"


def _type_for(schema: Any, depth: int, names: _Counter, top: bool = False) -> Any:
    if depth > MAX_DEPTH:
        raise UnsupportedSchema("schema nested too deeply")
    if schema is True or schema == {}:
        return Any
    if not isinstance(schema, dict):
        raise UnsupportedSchema(f"schema must be an object, got {type(schema).__name__}")

    unknown = set(schema) - HANDLED - IGNORED
    if unknown:
        raise UnsupportedSchema(f"unsupported keyword(s): {', '.join(sorted(unknown))}")

    if "const" in schema:
        return Literal[schema["const"]]  # type: ignore[valid-type]
    if "enum" in schema:
        values = schema["enum"]
        if not isinstance(values, list) or not values:
            raise UnsupportedSchema("enum must be a non-empty list")
        if any(isinstance(v, (dict, list)) for v in values):
            raise UnsupportedSchema("enum of objects/arrays not supported")
        return Literal[tuple(values)]  # type: ignore[valid-type]

    for key in ("anyOf", "oneOf"):
        if key in schema:
            options = schema[key]
            if not isinstance(options, list) or not options:
                raise UnsupportedSchema(f"{key} must be a non-empty list")
            rest = {k: v for k, v in schema.items() if k not in (key, *IGNORED)}
            types = tuple(_type_for({**rest, **o} if isinstance(o, dict) else o,
                                    depth + 1, names) for o in options)
            return Union[types]  # type: ignore[return-value]

    t = schema.get("type")
    if isinstance(t, list):
        if not t:
            raise UnsupportedSchema("empty type list")
        rest = {k: v for k, v in schema.items() if k != "type"}
        return Union[tuple(_type_for({**rest, "type": x}, depth + 1, names) for x in t)]
    if t is None:
        if "properties" in schema:
            t = "object"
        else:
            raise UnsupportedSchema("schema without a type")

    if t == "string":
        meta: list = []
        if "minLength" in schema or "maxLength" in schema:
            meta.append(Field(min_length=schema.get("minLength"),
                              max_length=schema.get("maxLength")))
        if "pattern" in schema:
            meta.append(_search(schema["pattern"]))
        return Annotated[(StrictStr, *meta)] if meta else StrictStr
    if t == "integer":
        return Annotated[StrictInt, _num_bounds(schema)]
    if t == "number":
        return Annotated[Union[StrictInt, StrictFloat], _num_bounds(schema)]
    if t == "boolean":
        return StrictBool
    if t == "null":
        return type(None)
    if t == "array":
        item = _type_for(schema.get("items", True), depth + 1, names)
        return Annotated[list[item], Field(min_length=schema.get("minItems"),  # type: ignore[valid-type]
                                           max_length=schema.get("maxItems"))]
    if t == "object":
        return _object_model(schema, depth, names, top)
    raise UnsupportedSchema(f"unsupported type {t!r}")


def _object_model(schema: dict, depth: int, names: _Counter, top: bool) -> type[BaseModel]:
    props = schema.get("properties", {})
    if not isinstance(props, dict):
        raise UnsupportedSchema("properties must be an object")
    required = set(schema.get("required", []) or [])
    if not required <= set(props):
        raise UnsupportedSchema("required lists undeclared properties")

    extra = "forbid"
    if not top:
        ap = schema.get("additionalProperties", True)
        if isinstance(ap, dict):
            raise UnsupportedSchema("additionalProperties schemas not supported")
        extra = "allow" if ap else "forbid"

    fields: dict[str, Any] = {}
    for i, (prop, sub) in enumerate(props.items()):
        typ = _type_for(sub, depth + 1, names)
        if prop in required:
            fields[f"f{i}"] = (typ, Field(..., alias=prop))
        else:
            fields[f"f{i}"] = (Optional[typ], Field(None, alias=prop))
    return create_model(  # type: ignore[call-overload]
        names.next("Args" if top else "Obj"),
        __config__=ConfigDict(extra=extra, strict=True, populate_by_name=False),
        **fields,
    )


def compile_input_schema(schema: Any) -> type[BaseModel]:
    """Return a model that validates a tools/call `arguments` object."""
    if schema is None:
        schema = {"type": "object", "properties": {}}
    if not isinstance(schema, dict) or schema.get("type", "object") != "object":
        raise UnsupportedSchema("inputSchema must be an object schema")
    model = _type_for(schema, 0, _Counter(), top=True)
    assert isinstance(model, type) and issubclass(model, BaseModel)
    return model


def string_arguments(schema: Any) -> set[str]:
    """Top-level properties that can carry a string (directly, in a list, nested).

    These are the arguments a confused deputy can abuse (paths, URLs, commands), so
    the policy must constrain each one or mark it free text.
    """
    out: set[str] = set()
    props = (schema or {}).get("properties", {}) if isinstance(schema, dict) else {}
    for name, sub in props.items():
        if _can_hold_string(sub, 0):
            out.add(name)
    return out


def _can_hold_string(schema: Any, depth: int) -> bool:
    if depth > MAX_DEPTH or schema is True or schema == {}:
        return True  # unknown shape: assume it can
    if not isinstance(schema, dict):
        return True
    if "enum" in schema:
        return False  # a fixed set of values is already constrained
    if "const" in schema:
        return False
    for key in ("anyOf", "oneOf"):
        if key in schema:
            return any(_can_hold_string(o, depth + 1) for o in schema[key])
    t = schema.get("type")
    types = t if isinstance(t, list) else [t]
    if "string" in types or t is None:
        return True
    if "array" in types:
        return _can_hold_string(schema.get("items", True), depth + 1)
    if "object" in types:
        return any(_can_hold_string(s, depth + 1)
                   for s in schema.get("properties", {}).values()) or \
            schema.get("additionalProperties", True) is not False
    return False
