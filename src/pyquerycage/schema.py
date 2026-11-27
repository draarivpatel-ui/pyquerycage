"""Typed scalar schema validation for query parameters."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Callable, Mapping, Optional, Tuple

from ._text import first_forbidden_character
from .errors import ERROR_CODES, QueryPolicyError

SchemaErrorCallback = Callable[[str, str, str], None]

_SCHEMA_TYPES = ("str", "int", "float", "bool", "enum", "uuid", "iso_date")
_INT_PATTERN = re.compile(r"^[+-]?[0-9]+$")
_FLOAT_PATTERN = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")
_UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ISO_DATE_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_BOOL_VALUES = frozenset(("true", "false", "1", "0", "yes", "no", "on", "off"))
_RULE_KEYS = frozenset(
    (
        "type",
        "required",
        "multiple",
        "min_length",
        "max_length",
        "minimum",
        "maximum",
        "min",
        "max",
        "values",
    )
)


def _schema_error(detail: str, field: str) -> None:
    raise QueryPolicyError(ERROR_CODES["SCHEMA_INVALID"], detail, field)


def _optional_number(value: Any, field: str) -> Optional[float]:
    if value is None:
        return None
    if type(value) not in (int, float) or not math.isfinite(float(value)):
        _schema_error(field + " must be a finite number", field)
    return float(value)


def _optional_length(value: Any, field: str) -> Optional[int]:
    if value is None:
        return None
    if type(value) is not int or value < 0 or value > 100000:
        _schema_error(field + " must be an integer from 0 to 100000", field)
    return value


@dataclass(frozen=True)
class QueryFieldRule:
    """Immutable validation rule for one top-level query parameter."""

    type: str = "str"
    required: bool = False
    multiple: bool = False
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    values: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.type not in _SCHEMA_TYPES:
            _schema_error("schema type must be one of " + ",".join(_SCHEMA_TYPES), "type")
        if type(self.required) is not bool or type(self.multiple) is not bool:
            _schema_error("required and multiple must be boolean", "required")
        object.__setattr__(self, "min_length", _optional_length(self.min_length, "min_length"))
        object.__setattr__(self, "max_length", _optional_length(self.max_length, "max_length"))
        object.__setattr__(self, "minimum", _optional_number(self.minimum, "minimum"))
        object.__setattr__(self, "maximum", _optional_number(self.maximum, "maximum"))
        if self.min_length is not None and self.max_length is not None and self.min_length > self.max_length:
            _schema_error("min_length cannot exceed max_length", "min_length")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            _schema_error("minimum cannot exceed maximum", "minimum")
        if not isinstance(self.values, tuple):
            object.__setattr__(self, "values", tuple(self.values))
        if len(self.values) > 512:
            _schema_error("enum values cannot contain more than 512 entries", "values")
        for value in self.values:
            if not isinstance(value, str) or len(value) > 1024 or first_forbidden_character(value)[0] >= 0:
                _schema_error("enum values must be clean strings of at most 1024 characters", "values")
        if self.type == "enum" and not self.values:
            _schema_error("enum rules require at least one value", "values")
        if self.type != "enum" and self.values:
            _schema_error("values are only valid for enum rules", "values")

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "required": self.required,
            "multiple": self.multiple,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "values": list(self.values),
        }


def normalize_schema(schema: Any) -> Optional[Mapping[str, QueryFieldRule]]:
    """Validate and normalize a user supplied schema mapping."""

    if schema is None:
        return None
    if not isinstance(schema, Mapping):
        _schema_error("schema must be a mapping of parameter names to rules", "schema")
    if len(schema) > 256:
        _schema_error("schema cannot contain more than 256 parameters", "schema")
    output = {}
    for name, spec in schema.items():
        if not isinstance(name, str) or not name or len(name) > 256 or first_forbidden_character(name)[0] >= 0:
            _schema_error("schema parameter names must be clean non-empty strings", "schema")
        if isinstance(spec, str):
            spec_map = {"type": spec}
        elif isinstance(spec, Mapping):
            spec_map = dict(spec)
        else:
            _schema_error("schema rule must be a type string or mapping", name)
        unknown = sorted(set(spec_map) - _RULE_KEYS)
        if unknown:
            _schema_error("unknown schema rule field", name + "." + unknown[0])
        minimum = spec_map.get("minimum", spec_map.get("min"))
        maximum = spec_map.get("maximum", spec_map.get("max"))
        values = spec_map.get("values", ())
        if isinstance(values, str):
            _schema_error("enum values must be a list or tuple, not one string", name)
        try:
            rule = QueryFieldRule(
                type=spec_map.get("type", "str"),
                required=spec_map.get("required", False),
                multiple=spec_map.get("multiple", False),
                min_length=spec_map.get("min_length"),
                max_length=spec_map.get("max_length"),
                minimum=minimum,
                maximum=maximum,
                values=tuple(values),
            )
        except TypeError as error:
            _schema_error("schema values have invalid types", name)
        output[name] = rule
    return output


def _validate_int(value: str, rule: QueryFieldRule) -> str:
    digits = value[1:] if value.startswith(("+", "-")) else value
    if len(value) > 140 or len(digits) > 128 or not _INT_PATTERN.match(value):
        return ERROR_CODES["SCHEMA_TYPE"]
    number = int(value)
    if rule.minimum is not None and number < rule.minimum:
        return ERROR_CODES["SCHEMA_RANGE"]
    if rule.maximum is not None and number > rule.maximum:
        return ERROR_CODES["SCHEMA_RANGE"]
    return ""


def _validate_float(value: str, rule: QueryFieldRule) -> str:
    if len(value) > 140 or not _FLOAT_PATTERN.match(value):
        return ERROR_CODES["SCHEMA_TYPE"]
    try:
        number = float(value)
    except ValueError:
        return ERROR_CODES["SCHEMA_TYPE"]
    if not math.isfinite(number):
        return ERROR_CODES["SCHEMA_TYPE"]
    if rule.minimum is not None and number < rule.minimum:
        return ERROR_CODES["SCHEMA_RANGE"]
    if rule.maximum is not None and number > rule.maximum:
        return ERROR_CODES["SCHEMA_RANGE"]
    return ""


def validate_scalar(value: Any, rule: QueryFieldRule) -> str:
    """Return an error code for one scalar, or an empty string when valid."""

    if not isinstance(value, str):
        return ERROR_CODES["SCHEMA_TYPE"]
    if rule.type == "str":
        if rule.min_length is not None and len(value) < rule.min_length:
            return ERROR_CODES["SCHEMA_LENGTH"]
        if rule.max_length is not None and len(value) > rule.max_length:
            return ERROR_CODES["SCHEMA_LENGTH"]
        return ""
    if rule.type == "int":
        return _validate_int(value, rule)
    if rule.type == "float":
        return _validate_float(value, rule)
    if rule.type == "bool":
        return "" if value.lower() in _BOOL_VALUES else ERROR_CODES["SCHEMA_TYPE"]
    if rule.type == "enum":
        return "" if value in rule.values else ERROR_CODES["SCHEMA_ENUM"]
    if rule.type == "uuid":
        return "" if _UUID_PATTERN.match(value) else ERROR_CODES["SCHEMA_FORMAT"]
    if rule.type == "iso_date":
        if not _ISO_DATE_PATTERN.match(value):
            return ERROR_CODES["SCHEMA_FORMAT"]
        try:
            date(int(value[0:4]), int(value[5:7]), int(value[8:10]))
        except ValueError:
            return ERROR_CODES["SCHEMA_FORMAT"]
        return ""
    return ERROR_CODES["SCHEMA_TYPE"]


def validate_params_against_schema(tree: Mapping[str, Any], schema: Mapping[str, QueryFieldRule], error: SchemaErrorCallback) -> None:
    """Apply normalized schema rules to a parsed tree."""

    for name, rule in schema.items():
        present = name in tree
        value = tree.get(name)
        if not present or (rule.multiple and isinstance(value, (list, tuple)) and len(value) == 0):
            if rule.required:
                error(ERROR_CODES["SCHEMA_REQUIRED"], "required parameter is missing", name)
            continue
        is_sequence = isinstance(value, (list, tuple))
        if rule.multiple and not is_sequence:
            error(ERROR_CODES["SCHEMA_SHAPE"], "schema expects an array parameter", name)
            continue
        if not rule.multiple and is_sequence:
            error(ERROR_CODES["SCHEMA_SHAPE"], "schema expects a scalar parameter", name)
            continue
        if isinstance(value, Mapping):
            error(ERROR_CODES["SCHEMA_SHAPE"], "schema expects a scalar query value", name)
            continue
        values = list(value) if is_sequence else [value]
        for item in values:
            code = validate_scalar(item, rule)
            if code:
                messages = {
                    ERROR_CODES["SCHEMA_TYPE"]: "parameter value does not match the schema type",
                    ERROR_CODES["SCHEMA_RANGE"]: "parameter value is outside the schema range",
                    ERROR_CODES["SCHEMA_LENGTH"]: "parameter length is outside the schema bounds",
                    ERROR_CODES["SCHEMA_ENUM"]: "parameter value is outside the schema enum",
                    ERROR_CODES["SCHEMA_FORMAT"]: "parameter value does not match the schema format",
                }
                error(code, messages.get(code, "parameter failed schema validation"), name)
                break
