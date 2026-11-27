"""Typed errors and stable machine-readable error codes."""
from __future__ import annotations

from typing import Any, Optional

ERROR_CODES = {
    "INVALID_INPUT": "PYQUERYCAGE_INVALID_INPUT",
    "INVALID_POLICY": "PYQUERYCAGE_INVALID_POLICY",
    "UNKNOWN_POLICY": "PYQUERYCAGE_UNKNOWN_POLICY",
    "QUERY_TOO_LARGE": "PYQUERYCAGE_QUERY_TOO_LARGE",
    "TOO_MANY_PARAMS": "PYQUERYCAGE_TOO_MANY_PARAMS",
    "KEY_TOO_LONG": "PYQUERYCAGE_KEY_TOO_LONG",
    "VALUE_TOO_LONG": "PYQUERYCAGE_VALUE_TOO_LONG",
    "NESTING_TOO_DEEP": "PYQUERYCAGE_NESTING_TOO_DEEP",
    "ARRAY_INDEX_TOO_LARGE": "PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE",
    "ARRAY_NOT_ALLOWED": "PYQUERYCAGE_ARRAY_NOT_ALLOWED",
    "NESTING_NOT_ALLOWED": "PYQUERYCAGE_NESTING_NOT_ALLOWED",
    "MALFORMED_KEY": "PYQUERYCAGE_MALFORMED_KEY",
    "INVALID_ENCODING": "PYQUERYCAGE_INVALID_ENCODING",
    "INVALID_UNICODE": "PYQUERYCAGE_INVALID_UNICODE",
    "DOUBLE_ENCODING": "PYQUERYCAGE_DOUBLE_ENCODING",
    "NUL_BYTE": "PYQUERYCAGE_NUL_BYTE",
    "CRLF_INJECTION": "PYQUERYCAGE_CRLF_INJECTION",
    "CONTROL_CHARACTER": "PYQUERYCAGE_CONTROL_CHARACTER",
    "BIDI_OR_FORMAT_CHARACTER": "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER",
    "SEMICOLON_DELIMITER": "PYQUERYCAGE_SEMICOLON_DELIMITER",
    "FRAGMENT_SMUGGLING": "PYQUERYCAGE_FRAGMENT_SMUGGLING",
    "DUPLICATE_PARAMETER": "PYQUERYCAGE_DUPLICATE_PARAMETER",
    "CASE_COLLISION": "PYQUERYCAGE_CASE_COLLISION",
    "KEY_COLLISION": "PYQUERYCAGE_KEY_COLLISION",
    "SHAPE_CONFLICT": "PYQUERYCAGE_SHAPE_CONFLICT",
    "ATTRIBUTE_POLLUTION": "PYQUERYCAGE_ATTRIBUTE_POLLUTION",
    "PROTOTYPE_POLLUTION": "PYQUERYCAGE_PROTOTYPE_POLLUTION",
    "NOSQL_OPERATOR": "PYQUERYCAGE_NOSQL_OPERATOR",
    "DOT_PATH_TRAVERSAL": "PYQUERYCAGE_DOT_PATH_TRAVERSAL",
    "SECRET_IN_QUERY": "PYQUERYCAGE_SECRET_IN_QUERY",
    "SPARSE_ARRAY": "PYQUERYCAGE_SPARSE_ARRAY",
    "PARAMETER_NOT_ALLOWED": "PYQUERYCAGE_PARAMETER_NOT_ALLOWED",
    "SCHEMA_INVALID": "PYQUERYCAGE_SCHEMA_INVALID",
    "SCHEMA_REQUIRED": "PYQUERYCAGE_SCHEMA_REQUIRED",
    "SCHEMA_TYPE": "PYQUERYCAGE_SCHEMA_TYPE",
    "SCHEMA_SHAPE": "PYQUERYCAGE_SCHEMA_SHAPE",
    "SCHEMA_RANGE": "PYQUERYCAGE_SCHEMA_RANGE",
    "SCHEMA_LENGTH": "PYQUERYCAGE_SCHEMA_LENGTH",
    "SCHEMA_ENUM": "PYQUERYCAGE_SCHEMA_ENUM",
    "SCHEMA_FORMAT": "PYQUERYCAGE_SCHEMA_FORMAT",
    "FINDINGS_TRUNCATED": "PYQUERYCAGE_FINDINGS_TRUNCATED",
    "INCOMPLETE_AUDIT": "PYQUERYCAGE_INCOMPLETE_AUDIT",
    "SERIALIZATION_ERROR": "PYQUERYCAGE_SERIALIZATION_ERROR",
    "CLI_USAGE": "PYQUERYCAGE_CLI_USAGE",
    "INPUT_TOO_LARGE": "PYQUERYCAGE_INPUT_TOO_LARGE",
}

CODE = ERROR_CODES
PYQUERYCAGE_ERROR_CODES = ERROR_CODES


class QueryCageError(ValueError):
    """A typed pyquerycage error with a stable machine-readable code."""

    def __init__(self, code: str, detail: str, param: Optional[str] = None, index: Optional[int] = None) -> None:
        if not isinstance(code, str) or not code.startswith("PYQUERYCAGE_"):
            raise ValueError("QueryCageError code must be a PYQUERYCAGE_* string")
        if not isinstance(detail, str) or not detail:
            raise ValueError("QueryCageError detail must be a non-empty string")
        self.code = code
        self.detail = detail
        self.param = param
        self.index = index
        super().__init__(code + ": " + detail)

    def to_dict(self) -> dict:
        output = {
            "name": type(self).__name__,
            "code": self.code,
            "message": self.detail,
            "param": self.param,
            "index": self.index,
        }
        return output


class QueryPolicyError(QueryCageError):
    """Raised when a policy or schema definition is invalid."""


class QueryInputError(QueryCageError):
    """Raised when input is outside the supported query input types."""


class QueryValidationError(QueryCageError):
    """Raised by strict parsing when security validation fails."""


class QuerySerializationError(QueryCageError):
    """Raised when a value cannot be safely serialized."""


def fail(code: str, detail: str, param: Optional[str] = None, index: Optional[int] = None) -> None:
    raise QueryCageError(code, detail, param, index)
