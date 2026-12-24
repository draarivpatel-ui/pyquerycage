"""Bracket and dot path parsing plus dangerous key detection."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from ._text import iter_shadow_decodings
from .errors import ERROR_CODES

ErrorCallback = Callable[[str, str], None]

_JS_PROTOTYPE_NAMES = frozenset(
    (
        "proto",
        "constructor",
        "prototype",
        "tostring",
        "tolocalestring",
        "valueof",
        "hasownproperty",
        "isprototypeof",
        "propertyisenumerable",
        "definegetter",
        "definesetter",
        "lookupgetter",
        "lookupsetter",
    )
)
_SECRET_NAMES = frozenset(
    (
        "password",
        "passwd",
        "credential",
        "token",
        "accesstoken",
        "idtoken",
        "refreshtoken",
        "apikey",
        "secret",
        "clientsecret",
        "authorization",
        "jwt",
        "sessionid",
        "privatekey",
        "pwd",
        "passphrase",
        "passwords",
        "credentials",
        "authtoken",
        "bearertoken",
        "apitoken",
        "sessiontoken",
        "accesskey",
        "secretkey",
        "secretaccesskey",
        "awssecretaccesskey",
        "xapikey",
        "newpassword",
        "oldpassword",
        "currentpassword",
        "confirmpassword",
        "passwordconfirmation",
        "userpassword",
        "phpsessid",
        "jsessionid",
    )
)


@dataclass(frozen=True)
class PathSegment:
    """One parsed key path segment."""

    kind: str
    value: str
    numeric: Optional[int] = None

    def __post_init__(self) -> None:
        if self.kind not in ("key", "index", "append"):
            raise ValueError("path segment kind must be key, index, or append")
        if not isinstance(self.value, str):
            raise ValueError("path segment value must be a string")
        if self.kind == "index" and (type(self.numeric) is not int or self.numeric < 0):
            raise ValueError("index segments require a non-negative numeric value")
        if self.kind != "index" and self.numeric is not None:
            raise ValueError("only index segments may have a numeric value")


def _is_digits(value: str) -> bool:
    return bool(value) and all("0" <= char <= "9" for char in value)


def _strict_key_char(char: str) -> bool:
    return char.isascii() and (char.isalnum() or char in "-._~")


def _valid_strict_key(value: str) -> bool:
    return bool(value) and all(_strict_key_char(char) for char in value)


def _split_dot_segment(value: str, output: List[PathSegment], error: ErrorCallback) -> bool:
    if "." not in value:
        output.append(PathSegment("key", value))
        return True
    parts = value.split(".")
    if any(part == "" for part in parts):
        error(ERROR_CODES["MALFORMED_KEY"], "dot notation contains an empty path segment")
        return False
    for part in parts:
        output.append(PathSegment("key", part))
    return True


def tolerant_key_segments(key: str) -> Tuple[PathSegment, ...]:
    """Extract candidate key segments even when bracket or dot structure is malformed."""

    parts = []
    current = []
    for char in key:
        if char in "[].":
            if current:
                parts.append("".join(current))
                current = []
            continue
        current.append(char)
    if current:
        parts.append("".join(current))
    return tuple(PathSegment("key", part) for part in parts)


def parse_key_path(key: str, policy, error: ErrorCallback) -> Optional[Tuple[PathSegment, ...]]:
    """Parse a bounded bracket and optional dot path.

    Arrays of objects are intentionally outside the safe query subset. Numeric
    array syntax is accepted only in the final segment and only with canonical,
    non-negative indexes bounded by policy.
    """

    if key == "":
        error(ERROR_CODES["MALFORMED_KEY"], "empty parameter keys are not allowed")
        return None
    has_bracket = "[" in key or "]" in key
    if has_bracket and not policy.allow_brackets:
        error(ERROR_CODES["NESTING_NOT_ALLOWED"], "bracket notation is disabled by this policy")
        return None
    first_open = key.find("[")
    base_end = len(key) if first_open < 0 else first_open
    base = key[:base_end]
    if base == "":
        error(ERROR_CODES["MALFORMED_KEY"], "bracket paths must have a top level key")
        return None
    if "]" in base:
        error(ERROR_CODES["MALFORMED_KEY"], "unbalanced closing bracket in parameter key")
        return None

    raw_segments = [("key", base, None)]
    position = base_end
    while position < len(key):
        if key[position] != "[":
            error(ERROR_CODES["MALFORMED_KEY"], "unexpected text after bracket segment")
            return None
        close = key.find("]", position + 1)
        if close < 0:
            error(ERROR_CODES["MALFORMED_KEY"], "unbalanced opening bracket in parameter key")
            return None
        content = key[position + 1 : close]
        if "[" in content or "]" in content:
            error(ERROR_CODES["MALFORMED_KEY"], "nested or malformed brackets in parameter key")
            return None
        if content == "":
            raw_segments.append(("append", "", None))
        elif content.startswith("-"):
            error(ERROR_CODES["SPARSE_ARRAY"], "negative array indexes are not allowed")
            return None
        elif _is_digits(content):
            if len(content) > 1 and content.startswith("0"):
                error(ERROR_CODES["SPARSE_ARRAY"], "non canonical array indexes are not allowed")
                return None
            if len(content) > len(str(policy.max_array_index)):
                error(ERROR_CODES["ARRAY_INDEX_TOO_LARGE"], "array index exceeds the configured maximum")
                return None
            numeric = int(content)
            if numeric > policy.max_array_index:
                error(ERROR_CODES["ARRAY_INDEX_TOO_LARGE"], "array index exceeds the configured maximum")
                return None
            raw_segments.append(("index", str(numeric), numeric))
        else:
            raw_segments.append(("key", content, None))
        position = close + 1

    segments: List[PathSegment] = []
    for kind, value, numeric in raw_segments:
        if kind == "key":
            if policy.allow_dot_notation:
                if not _split_dot_segment(value, segments, error):
                    return None
            else:
                segments.append(PathSegment("key", value))
        elif kind == "append":
            segments.append(PathSegment("append", ""))
        else:
            segments.append(PathSegment("index", value, numeric))

    for index, segment in enumerate(segments):
        if segment.kind in ("append", "index") and index != len(segments) - 1:
            error(ERROR_CODES["MALFORMED_KEY"], "arrays of objects are outside the safe query subset")
            return None

    depth = len(segments) - 1
    if depth > policy.max_depth:
        error(ERROR_CODES["NESTING_TOO_DEEP"], "parameter nesting exceeds the configured maximum depth")
        return None
    uses_array = any(segment.kind in ("append", "index") for segment in segments)
    if uses_array and not policy.allow_arrays:
        error(ERROR_CODES["ARRAY_NOT_ALLOWED"], "array parameters are disabled by this policy")
        return None
    return tuple(segments)


def validate_strict_segments(segments: Tuple[PathSegment, ...], error: ErrorCallback) -> bool:
    """Validate key segments against the strict RFC 3986 unreserved subset."""

    for segment in segments:
        if segment.kind == "key" and not _valid_strict_key(segment.value):
            error(ERROR_CODES["MALFORMED_KEY"], "key is outside the strict RFC 3986 unreserved character subset")
            return False
    return True


def _security_normalize(value: str) -> str:
    return value.strip().lower()


def _compressed_name(value: str) -> str:
    return "".join(char for char in _security_normalize(value) if char not in "_.-[]")


def _variants(value: str) -> Tuple[str, ...]:
    output = [value]
    for decoded in iter_shadow_decodings(value):
        if decoded not in output:
            output.append(decoded)
    return tuple(output)


def inspect_key_security(key: str, segments: Tuple[PathSegment, ...], policy, error: ErrorCallback) -> bool:
    """Inspect decoded key segments and shadow decoding layers.

    Detection uses additional decoding layers only for classification. The
    canonical parameter value remains the single-decoded form.
    """

    clean = True
    nosql_seen = False
    prototype_seen = False
    attribute_seen = False
    secret_seen = False
    dot_seen = False

    if policy.block_mongo_dot_paths:
        for variant in _variants(key):
            if "." in variant:
                dot_seen = True
                break

    for segment in segments:
        if segment.kind != "key":
            continue
        for variant in _variants(segment.value):
            normalized = _security_normalize(variant)
            candidate_names = [normalized]
            candidate_names.extend(part for part in normalized.split(".") if part)
            compressed = _compressed_name(variant)
            for candidate in candidate_names:
                candidate_compressed = _compressed_name(candidate)
                if policy.reject_nosql_operators and candidate.startswith("$"):
                    nosql_seen = True
                if policy.block_prototype_keys and (
                    candidate_compressed in _JS_PROTOTYPE_NAMES or candidate in _JS_PROTOTYPE_NAMES
                ):
                    prototype_seen = True
                if policy.block_private_keys and candidate.startswith("_"):
                    attribute_seen = True
                if policy.reject_secrets and candidate_compressed in _SECRET_NAMES:
                    secret_seen = True
            if policy.block_mongo_dot_paths and "." in variant:
                dot_seen = True

    if nosql_seen:
        error(ERROR_CODES["NOSQL_OPERATOR"], "dollar prefixed NoSQL operator key segment detected")
        clean = False
    if prototype_seen:
        error(ERROR_CODES["PROTOTYPE_POLLUTION"], "forbidden object prototype key segment detected")
        clean = False
    if attribute_seen:
        error(ERROR_CODES["ATTRIBUTE_POLLUTION"], "private or dunder attribute key segment detected")
        clean = False
    if secret_seen:
        error(ERROR_CODES["SECRET_IN_QUERY"], "sensitive credential parameter detected and its value was redacted")
        clean = False
    if dot_seen:
        error(ERROR_CODES["DOT_PATH_TRAVERSAL"], "dot path key traversal is disabled by this policy")
        clean = False
    return clean


def root_for_param(param: str, policy) -> str:
    """Return the top-level root represented by a display parameter key."""

    end = len(param)
    bracket = param.find("[")
    if bracket >= 0:
        end = min(end, bracket)
    if policy.allow_dot_notation:
        dot = param.find(".")
        if dot >= 0:
            end = min(end, dot)
    return param[:end]
