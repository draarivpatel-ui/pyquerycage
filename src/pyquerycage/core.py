"""Core bounded query parser, firewall audit, sanitizer, and mapping helpers."""
from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ._canonical import scalar_to_string, serialize_tree
from ._immutable import FrozenDict, deep_freeze, mutable_copy
from ._keys import (
    PathSegment,
    inspect_key_security,
    parse_key_path,
    root_for_param,
    tolerant_key_segments,
    validate_strict_segments,
)
from ._text import (
    decode_component_once,
    exact_string,
    first_forbidden_character,
    has_percent_triplet,
    neutralize_terminal,
    utf8_byte_length,
    utf8_byte_length_capped,
)
from .errors import ERROR_CODES, QueryCageError, QueryInputError, QueryValidationError
from .model import QueryAuditResult, QueryFinding, QueryStats
from .policy import QueryPolicy, normalize_policy
from .schema import QueryFieldRule, normalize_schema, validate_params_against_schema

_SENTINEL = object()
_MAX_SHADOW_PARAM_CHARS = 160


@dataclass
class _Entry:
    ordinal: int
    raw_key: str
    raw_value: str
    direct: bool = False
    original_key: str = ""
    object_path: Optional[Tuple[Any, ...]] = None
    key: str = ""
    value: str = ""
    path: Tuple[PathSegment, ...] = field(default_factory=tuple)
    depth: int = 0
    uses_array: bool = False
    root_key: str = ""
    values: Optional[List[str]] = None

    def __post_init__(self) -> None:
        if not self.original_key:
            self.original_key = self.raw_key


class _State:
    def __init__(self, policy: QueryPolicy) -> None:
        self.policy = policy
        self.findings: List[QueryFinding] = []
        self.truncated_findings = False
        self.byte_length = 0
        self.param_count = 0
        self.input_key_count = 0
        self.entry_count = 0
        self.max_depth_observed = 0
        self.duplicate_count = 0
        self.array_count = 0
        self.limit_hit = False


def _add_finding(
    state: _State,
    code: str,
    severity: str,
    message: str,
    param: Optional[str] = None,
    index: Optional[int] = None,
    path: Sequence[str] = (),
) -> None:
    if len(state.findings) >= state.policy.max_findings:
        state.truncated_findings = True
        return
    clean_param = None
    if isinstance(param, str):
        clean_param = neutralize_terminal(param, _MAX_SHADOW_PARAM_CHARS)
    clean_path = tuple(neutralize_terminal(part, 80) for part in path)
    state.findings.append(
        QueryFinding(
            code=code,
            severity=severity,
            message=message,
            param=clean_param,
            index=index,
            path=clean_path,
        )
    )


def _error(state: _State, code: str, message: str, param: Optional[str] = None, index: Optional[int] = None) -> None:
    _add_finding(state, code, "error", message, param, index)


def _warning(state: _State, code: str, message: str, param: Optional[str] = None, index: Optional[int] = None) -> None:
    _add_finding(state, code, "warning", message, param, index)


def _entry_error(entry: _Entry, state: _State, code: str, message: str) -> None:
    _error(state, code, message, entry.key or entry.raw_key, entry.ordinal)


def _decode_bytes_input(data: bytes, state: _State) -> Optional[str]:
    try:
        return bytes.decode(data, "utf-8", "strict")
    except UnicodeDecodeError:
        _error(state, ERROR_CODES["INVALID_ENCODING"], "query bytes are not valid UTF-8")
        return None
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "query bytes could not be decoded safely")
        return None


def _consume_query_input(input_value: Any, state: _State) -> List[_Entry]:
    if isinstance(input_value, bytes):
        try:
            state.byte_length = bytes.__len__(input_value)
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "query byte input length could not be read safely")
            return []
        if state.byte_length > state.policy.max_bytes:
            _error(state, ERROR_CODES["QUERY_TOO_LARGE"], "query byte length exceeds the configured maximum")
            return []
        source = _decode_bytes_input(input_value, state)
        if source is None:
            return []
    elif isinstance(input_value, str):
        try:
            if type(input_value) is not str and str.__len__(input_value) > state.policy.max_bytes:
                state.byte_length = state.policy.max_bytes + 1
                _error(state, ERROR_CODES["QUERY_TOO_LARGE"], "query byte length exceeds the configured maximum")
                return []
            source = exact_string(input_value)
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "query string input could not be read safely")
            return []
        state.byte_length = utf8_byte_length_capped(source, state.policy.max_bytes)
        if state.byte_length > state.policy.max_bytes:
            _error(state, ERROR_CODES["QUERY_TOO_LARGE"], "query byte length exceeds the configured maximum")
            return []
    else:
        _error(state, ERROR_CODES["INVALID_INPUT"], "query input must be a string or UTF-8 bytes")
        return []

    if source.startswith("?"):
        source = source[1:]
        state.byte_length = utf8_byte_length_capped(source, state.policy.max_bytes)
    if state.policy.reject_fragments and "#" in source:
        _error(state, ERROR_CODES["FRAGMENT_SMUGGLING"], "raw fragment delimiters are not allowed inside a query string")

    entries: List[_Entry] = []
    position = 0
    source_length = len(source)
    ordinal = 0
    too_many_reported = False
    while True:
        ampersand = source.find("&", position)
        end = source_length if ampersand < 0 else ampersand
        if end > position:
            ordinal += 1
            if ordinal <= state.policy.max_params:
                piece = source[position:end]
                equal = piece.find("=")
                raw_key = piece if equal < 0 else piece[:equal]
                raw_value = "" if equal < 0 else piece[equal + 1 :]
                if state.policy.reject_semicolons and ";" in piece:
                    _error(
                        state,
                        ERROR_CODES["SEMICOLON_DELIMITER"],
                        "semicolon delimiters create parser differential risk",
                        raw_key,
                        ordinal,
                    )
                entries.append(_Entry(ordinal=ordinal, raw_key=raw_key, raw_value=raw_value, direct=False))
            elif not too_many_reported:
                _error(state, ERROR_CODES["TOO_MANY_PARAMS"], "query parameter count exceeds the configured maximum")
                too_many_reported = True
        if ampersand < 0:
            break
        position = ampersand + 1
    state.param_count = ordinal
    return entries


def _decode_component_for_entry(entry: _Entry, state: _State, raw: str, label: str) -> Optional[str]:
    try:
        decoded = decode_component_once(raw, plus_as_space=True)
    except (TypeError, ValueError, UnicodeDecodeError):
        _error(
            state,
            ERROR_CODES["INVALID_ENCODING"],
            "parameter " + label + " is not valid strict UTF-8 percent encoding",
            entry.key or entry.raw_key,
            entry.ordinal,
        )
        return None
    if state.policy.reject_double_encoding and has_percent_triplet(decoded):
        _error(
            state,
            ERROR_CODES["DOUBLE_ENCODING"],
            "multiple layers of percent encoding are not allowed",
            entry.key or entry.raw_key,
            entry.ordinal,
        )
    return decoded


def _validate_text_component(entry: _Entry, state: _State, value: str, label: str, maximum: int) -> bool:
    valid = True
    if len(value) > maximum or utf8_byte_length(value) > maximum:
        code = ERROR_CODES["KEY_TOO_LONG"] if label == "key" else ERROR_CODES["VALUE_TOO_LONG"]
        _error(state, code, "parameter " + label + " exceeds the configured byte length", entry.key or entry.raw_key, entry.ordinal)
        valid = False
    _, char, kind = first_forbidden_character(value)
    if kind:
        if kind == "surrogate":
            code = ERROR_CODES["INVALID_UNICODE"]
            message = "parameter " + label + " contains a lone UTF-16 surrogate"
        elif kind == "nul":
            code = ERROR_CODES["NUL_BYTE"]
            message = "parameter " + label + " contains a NUL byte"
        elif kind == "crlf":
            code = ERROR_CODES["CRLF_INJECTION"]
            message = "parameter " + label + " contains a CR or LF character"
        elif kind == "control":
            code = ERROR_CODES["CONTROL_CHARACTER"]
            message = "parameter " + label + " contains a control character"
        else:
            code = ERROR_CODES["BIDI_OR_FORMAT_CHARACTER"]
            message = "parameter " + label + " contains a bidirectional, zero-width, or format character"
        _error(state, code, message, entry.key or entry.raw_key, entry.ordinal)
        valid = False
    if state.policy.reject_semicolons and ";" in value:
        _error(
            state,
            ERROR_CODES["SEMICOLON_DELIMITER"],
            "semicolon characters create parser differential risk",
            entry.key or entry.raw_key,
            entry.ordinal,
        )
        valid = False
    return valid


def _inspect_malformed_key_text(display_key: str, state: _State, index: Optional[int] = None) -> None:
    segments = tolerant_key_segments(display_key)
    if not segments:
        return

    def path_error(code: str, message: str) -> None:
        _error(state, code, message, display_key, index)

    inspect_key_security(display_key, segments, state.policy, path_error)


def _inspect_malformed_key_security(entry: _Entry, state: _State) -> None:
    _inspect_malformed_key_text(entry.key or entry.raw_key, state, entry.ordinal)


def _prepare_entry(entry: _Entry, state: _State) -> Optional[_Entry]:
    key = _decode_component_for_entry(entry, state, entry.raw_key, "key")
    if key is None:
        return None
    entry.key = key
    value = _decode_component_for_entry(entry, state, entry.raw_value, "value")
    if value is None:
        return None
    entry.value = value
    valid_key = _validate_text_component(entry, state, key, "key", state.policy.max_key_length)
    valid_value = _validate_text_component(entry, state, value, "value", state.policy.max_value_length)
    if not valid_key or not valid_value:
        return None

    def path_error(code: str, message: str) -> None:
        _error(state, code, message, entry.key, entry.ordinal)

    path = parse_key_path(entry.key, state.policy, path_error)
    if path is None:
        _inspect_malformed_key_security(entry, state)
        return None
    entry.path = path
    entry.depth = len(path) - 1
    entry.uses_array = any(segment.kind in ("append", "index") for segment in path)
    entry.root_key = path[0].value if path and path[0].kind == "key" else ""

    if state.policy.allowed_params is not None and entry.root_key not in state.policy.allowed_params:
        _error(state, ERROR_CODES["PARAMETER_NOT_ALLOWED"], "parameter is outside the configured allowlist", entry.key, entry.ordinal)
        return None
    if entry.root_key in state.policy.blocked_params:
        _error(state, ERROR_CODES["PARAMETER_NOT_ALLOWED"], "parameter is explicitly blocked by policy", entry.key, entry.ordinal)
        return None
    if entry.uses_array and state.policy.array_param_allowlist is not None and entry.root_key not in state.policy.array_param_allowlist:
        _error(state, ERROR_CODES["ARRAY_NOT_ALLOWED"], "array parameter is outside the configured allowlist", entry.key, entry.ordinal)
        return None
    if not inspect_key_security(entry.key, entry.path, state.policy, path_error):
        return None
    if state.policy.strict_key_names and not validate_strict_segments(entry.path, path_error):
        return None
    state.max_depth_observed = max(state.max_depth_observed, entry.depth)
    return entry


def _display_object_path(parts: Sequence[Any]) -> str:
    output = ""
    first_key = True
    for part in parts:
        if isinstance(part, str):
            if first_key:
                output += part
                first_key = False
            else:
                output += "[" + part + "]"
        elif type(part) is int:
            output += "[" + str(part) + "]"
    return output


def _combine_object_path(entry: _Entry, state: _State) -> Optional[_Entry]:
    if entry.object_path is None:
        return None
    segments: List[PathSegment] = []

    def path_error(code: str, message: str) -> None:
        _error(state, code, message, entry.raw_key, entry.ordinal)

    for part in entry.object_path:
        if isinstance(part, str):
            parsed = parse_key_path(part, state.policy, path_error)
            if parsed is None:
                return None
            segments.extend(parsed)
        elif type(part) is int:
            if part > state.policy.max_array_index:
                path_error(ERROR_CODES["ARRAY_INDEX_TOO_LARGE"], "array index exceeds the configured maximum")
                return None
            segments.append(PathSegment("index", str(part), part))
        else:
            path_error(ERROR_CODES["INVALID_INPUT"], "object paths must contain only strings and array indexes")
            return None
    for index, segment in enumerate(segments):
        if segment.kind in ("append", "index") and index != len(segments) - 1:
            path_error(ERROR_CODES["MALFORMED_KEY"], "arrays of objects are outside the safe query subset")
            return None
    entry.path = tuple(segments)
    entry.depth = len(segments) - 1
    entry.uses_array = any(segment.kind in ("append", "index") for segment in segments)
    entry.root_key = segments[0].value if segments and segments[0].kind == "key" else ""
    if entry.depth > state.policy.max_depth:
        path_error(ERROR_CODES["NESTING_TOO_DEEP"], "parameter nesting exceeds the configured maximum depth")
        return None
    if entry.uses_array and not state.policy.allow_arrays:
        path_error(ERROR_CODES["ARRAY_NOT_ALLOWED"], "array parameters are disabled by this policy")
        return None
    entry.key = _display_object_path(entry.object_path)
    entry.value = entry.raw_value
    return entry


def _prepare_object_entry(entry: _Entry, state: _State) -> Optional[_Entry]:
    valid_key = _validate_text_component(entry, state, entry.raw_key, "key", state.policy.max_key_length)
    valid_value = _validate_text_component(entry, state, entry.raw_value, "value", state.policy.max_value_length)
    if not valid_key or not valid_value:
        return None
    combined = _combine_object_path(entry, state)
    if combined is None:
        _inspect_malformed_key_security(entry, state)
        return None

    def path_error(code: str, message: str) -> None:
        _error(state, code, message, entry.key, entry.ordinal)

    if state.policy.allowed_params is not None and entry.root_key not in state.policy.allowed_params:
        _error(state, ERROR_CODES["PARAMETER_NOT_ALLOWED"], "parameter is outside the configured allowlist", entry.key, entry.ordinal)
        return None
    if entry.root_key in state.policy.blocked_params:
        _error(state, ERROR_CODES["PARAMETER_NOT_ALLOWED"], "parameter is explicitly blocked by policy", entry.key, entry.ordinal)
        return None
    if entry.uses_array and state.policy.array_param_allowlist is not None and entry.root_key not in state.policy.array_param_allowlist:
        _error(state, ERROR_CODES["ARRAY_NOT_ALLOWED"], "array parameter is outside the configured allowlist", entry.key, entry.ordinal)
        return None
    if not inspect_key_security(entry.key, entry.path, state.policy, path_error):
        return None
    if state.policy.strict_key_names and not validate_strict_segments(entry.path, path_error):
        return None
    state.max_depth_observed = max(state.max_depth_observed, entry.depth)
    return entry


def _path_key(entry: _Entry) -> Tuple[Tuple[str, str], ...]:
    return tuple((segment.kind, segment.value) for segment in entry.path)


def _detect_collisions(entries: List[_Entry], state: _State) -> None:
    roots: Dict[str, List[_Entry]] = {}
    shapes: Dict[str, set] = {}
    array_kinds: Dict[str, set] = {}
    for entry in entries:
        roots.setdefault(entry.root_key.casefold(), []).append(entry)
        shapes.setdefault(entry.root_key, set()).add(entry.uses_array)
        if entry.uses_array and entry.path:
            array_kinds.setdefault(entry.root_key, set()).add(entry.path[-1].kind)

    for lowered, group in roots.items():
        variants = {entry.root_key for entry in group}
        if len(variants) > 1:
            first = group[0]
            severity = "error" if state.policy.reject_case_collisions else "warning"
            _add_finding(
                state,
                ERROR_CODES["CASE_COLLISION"],
                severity,
                "parameter names differ only by letter case",
                first.key,
                first.ordinal,
            )

    siblings: Dict[Tuple[Tuple[str, str], ...], Dict[str, str]] = {}
    for entry in entries:
        for index in range(1, len(entry.path)):
            segment = entry.path[index]
            if segment.kind != "key":
                continue
            parent = _path_key(entry)[:index]
            known = siblings.setdefault(parent, {})
            if known.setdefault(segment.value.casefold(), segment.value) != segment.value:
                _add_finding(
                    state,
                    ERROR_CODES["CASE_COLLISION"],
                    "error" if state.policy.reject_case_collisions else "warning",
                    "nested parameter names differ only by letter case",
                    entry.key,
                    entry.ordinal,
                )

    for root, shape_variants in shapes.items():
        if len(shape_variants) > 1:
            first = next((entry for entry in entries if entry.root_key == root), None)
            severity = "error" if state.policy.reject_scalar_array_confusion else "warning"
            _add_finding(
                state,
                ERROR_CODES["SHAPE_CONFLICT"],
                severity,
                "scalar and array forms of the same parameter conflict",
                first.key if first else root,
                first.ordinal if first else None,
            )

    for root, kinds in array_kinds.items():
        if "append" in kinds and "index" in kinds:
            first = next((entry for entry in entries if entry.root_key == root), None)
            _error(
                state,
                ERROR_CODES["SHAPE_CONFLICT"],
                "array append and explicit index forms conflict",
                first.key if first else root,
                first.ordinal if first else None,
            )


def _resolve_duplicates(entries: List[_Entry], state: _State) -> List[_Entry]:
    groups: Dict[Tuple[Tuple[str, str], ...], List[_Entry]] = {}
    direct: List[_Entry] = []
    for entry in entries:
        if entry.path and entry.path[-1].kind == "append":
            direct.append(entry)
            continue
        groups.setdefault(_path_key(entry), []).append(entry)

    selected: List[_Entry] = []
    for group in groups.values():
        if len(group) == 1:
            selected.append(group[0])
            continue
        first = group[0]
        state.duplicate_count += len(group) - 1
        variants = {entry.original_key for entry in group}
        if len(variants) > 1:
            severity = "error" if state.policy.reject_key_collisions else "warning"
            _add_finding(
                state,
                ERROR_CODES["KEY_COLLISION"],
                severity,
                "different encoded key forms normalize to the same parameter",
                first.key,
                first.ordinal,
            )
        array_path = first.path and first.path[-1].kind in ("append", "index")
        if array_path:
            _error(
                state,
                ERROR_CODES["DUPLICATE_PARAMETER"],
                "duplicate explicit array indexes are ambiguous",
                first.key,
                first.ordinal,
            )
            selected.append(first)
        elif state.policy.duplicate_policy == "first":
            _warning(state, ERROR_CODES["DUPLICATE_PARAMETER"], "duplicate parameter resolved to the first value", first.key, first.ordinal)
            selected.append(first)
        elif state.policy.duplicate_policy == "last":
            _warning(state, ERROR_CODES["DUPLICATE_PARAMETER"], "duplicate parameter resolved to the last value", first.key, first.ordinal)
            selected.append(group[-1])
        elif state.policy.duplicate_policy == "allow_list" and first.root_key in state.policy.duplicate_allowlist:
            _warning(
                state,
                ERROR_CODES["DUPLICATE_PARAMETER"],
                "allowlisted duplicate parameter collected as an array",
                first.key,
                first.ordinal,
            )
            first.values = [entry.value for entry in group]
            selected.append(first)
        else:
            _error(
                state,
                ERROR_CODES["DUPLICATE_PARAMETER"],
                "duplicate parameter key creates HTTP parameter pollution risk",
                first.key,
                first.ordinal,
            )
            selected.append(first)
    selected.extend(direct)
    selected.sort(key=lambda entry: entry.ordinal)
    return selected


def _insert_entry(tree: Dict[str, Any], entry: _Entry, state: _State) -> None:
    node: Any = tree
    values = entry.values if entry.values is not None else [entry.value]
    for index, segment in enumerate(entry.path):
        final = index == len(entry.path) - 1
        if segment.kind == "key":
            if not isinstance(node, dict):
                _error(state, ERROR_CODES["SHAPE_CONFLICT"], "parameter shape conflicts between object and array forms", entry.key, entry.ordinal)
                return
            if final:
                if segment.value in node:
                    _error(state, ERROR_CODES["SHAPE_CONFLICT"], "parameter shape conflicts with an existing nested value", entry.key, entry.ordinal)
                    return
                node[segment.value] = values[0] if len(values) == 1 else list(values)
                return
            next_segment = entry.path[index + 1]
            want_array = next_segment.kind in ("append", "index")
            if segment.value not in node:
                node[segment.value] = [] if want_array else {}
            elif want_array and not isinstance(node[segment.value], list):
                _error(state, ERROR_CODES["SHAPE_CONFLICT"], "scalar and array parameter shapes conflict", entry.key, entry.ordinal)
                return
            elif not want_array and not isinstance(node[segment.value], dict):
                _error(state, ERROR_CODES["SHAPE_CONFLICT"], "scalar and object parameter shapes conflict", entry.key, entry.ordinal)
                return
            node = node[segment.value]
            continue

        if not isinstance(node, list):
            _error(state, ERROR_CODES["SHAPE_CONFLICT"], "scalar and array parameter shapes conflict", entry.key, entry.ordinal)
            return
        if not final:
            _error(state, ERROR_CODES["MALFORMED_KEY"], "arrays of objects are outside the safe query subset", entry.key, entry.ordinal)
            return
        if segment.kind == "append":
            if len(node) + len(values) > state.policy.max_array_length:
                _error(state, ERROR_CODES["SPARSE_ARRAY"], "array parameter exceeds the configured maximum length", entry.key, entry.ordinal)
                return
            node.extend(values)
            return
        numeric = segment.numeric if segment.numeric is not None else 0
        if numeric >= state.policy.max_array_length:
            _error(state, ERROR_CODES["SPARSE_ARRAY"], "array parameter exceeds the configured maximum length", entry.key, entry.ordinal)
            return
        while len(node) <= numeric:
            node.append(_SENTINEL)
        if node[numeric] is not _SENTINEL:
            _error(state, ERROR_CODES["DUPLICATE_PARAMETER"], "array append and explicit index overlap ambiguously", entry.key, entry.ordinal)
            return
        node[numeric] = values[0]


def _validate_array_tree(node: Any, state: _State, label: Optional[str] = None) -> None:
    if isinstance(node, list):
        state.array_count += 1
        if len(node) > state.policy.max_array_length:
            _error(state, ERROR_CODES["SPARSE_ARRAY"], "array parameter exceeds the configured maximum length", label)
        if any(item is _SENTINEL for item in node):
            _error(state, ERROR_CODES["SPARSE_ARRAY"], "sparse array indexes are not allowed", label)
        return
    if isinstance(node, dict):
        for key, child in node.items():
            _validate_array_tree(child, state, key if label is None else label)


def _replace_sentinels(node: Any) -> Any:
    if isinstance(node, dict):
        for key, child in list(node.items()):
            node[key] = _replace_sentinels(child)
        return node
    if isinstance(node, list):
        return [None if item is _SENTINEL else _replace_sentinels(item) for item in node]
    return node


def _schema_error_callback(state: _State):
    def add(code: str, message: str, param: str) -> None:
        _error(state, code, message, param)

    return add


def _schema_is_normalized(schema: Any) -> bool:
    return isinstance(schema, Mapping) and all(isinstance(rule, QueryFieldRule) for rule in schema.values())


def _normalize_schema_once(schema: Any):
    if schema is None or _schema_is_normalized(schema):
        return schema
    return normalize_schema(schema)


def _finish_analysis(entries: List[_Entry], state: _State, schema: Any) -> QueryAuditResult:
    prepared: List[_Entry] = []
    for entry in entries:
        result = _prepare_object_entry(entry, state) if entry.direct else _prepare_entry(entry, state)
        if result is not None:
            prepared.append(result)
    state.entry_count = len(prepared)
    _detect_collisions(prepared, state)
    selected = _resolve_duplicates(prepared, state)

    tree: Dict[str, Any] = {}
    for entry in selected:
        _insert_entry(tree, entry, state)
    _validate_array_tree(tree, state)
    normalized_schema = _normalize_schema_once(schema)
    if normalized_schema:
        validate_params_against_schema(tree, normalized_schema, _schema_error_callback(state))
    tree = _replace_sentinels(tree)

    try:
        frozen = deep_freeze(tree)
    except TypeError:
        frozen = FrozenDict()
    try:
        canonical = serialize_tree(tree)
    except (TypeError, ValueError, UnicodeEncodeError):
        canonical = ""

    stats = QueryStats(
        byte_length=state.byte_length,
        param_count=state.param_count,
        entry_count=state.entry_count,
        max_depth_observed=state.max_depth_observed,
        truncated_findings=state.truncated_findings,
        duplicate_count=state.duplicate_count,
        array_count=state.array_count,
    )
    has_error = any(finding.severity == "error" for finding in state.findings)
    ok = not has_error and not state.truncated_findings
    return QueryAuditResult(
        ok=ok,
        params=frozen,
        findings=tuple(state.findings),
        stats=stats,
        policy=state.policy,
        canonical_query=canonical,
    )


def audit_query(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> QueryAuditResult:
    """Audit a raw query string without raising on hostile input."""

    resolved_policy = normalize_policy(policy, **policy_overrides)
    state = _State(resolved_policy)
    entries = _consume_query_input(input_value, state)
    return _finish_analysis(entries, state, schema)


def _scalar_or_error(value: Any) -> Optional[str]:
    try:
        return scalar_to_string(value)
    except Exception:
        return None


def _scan_rejected_value_security(value: Any, object_path: Tuple[Any, ...], state: _State) -> None:
    budget = state.policy.max_params
    scanned = 0
    seen = {}
    stack = [(object_path, value)]
    while stack and scanned < budget:
        path, node = stack.pop()
        if len(path) > state.policy.max_depth + 2:
            continue
        if isinstance(node, Mapping):
            identity = id(node)
            if identity in seen:
                continue
            seen[identity] = node
            try:
                iterator = iter(node.items())
            except Exception:
                continue
            try:
                for key, child in iterator:
                    scanned += 1
                    if scanned >= budget:
                        break
                    if not isinstance(key, str):
                        continue
                    try:
                        key = exact_string(key)
                    except Exception:
                        continue
                    child_path = path + (key,)
                    _inspect_malformed_key_text(_display_object_path(child_path), state)
                    if isinstance(child, (Mapping, list, tuple)):
                        stack.append((child_path, child))
            except Exception:
                continue
            continue
        if isinstance(node, (list, tuple)):
            try:
                if len(node) > state.policy.max_array_length:
                    continue
                for index, item in enumerate(node):
                    if index >= state.policy.max_array_length:
                        break
                    if isinstance(item, (Mapping, list, tuple)):
                        stack.append((path + (index,), item))
            except Exception:
                continue


def _str_subclass_exceeds_limit(value: Any, maximum: int) -> bool:
    return isinstance(value, str) and type(value) is not str and str.__len__(value) > maximum


def _append_object_entry(state: _State, entries: List[_Entry], object_path: Tuple[Any, ...], value: Any) -> bool:
    state.param_count += 1
    if state.param_count > state.policy.max_params:
        if not state.limit_hit:
            _error(state, ERROR_CODES["TOO_MANY_PARAMS"], "query parameter count exceeds the configured maximum")
            state.limit_hit = True
        return False
    if _str_subclass_exceeds_limit(value, state.policy.max_value_length):
        _error(state, ERROR_CODES["VALUE_TOO_LONG"], "parameter value exceeds the configured byte length", _display_object_path(object_path))
        return True
    scalar = _scalar_or_error(value)
    if scalar is None:
        _inspect_malformed_key_text(_display_object_path(object_path), state)
        if isinstance(value, (Mapping, list, tuple)):
            _scan_rejected_value_security(value, object_path, state)
        _error(state, ERROR_CODES["INVALID_INPUT"], "parameter values must be scalar query values, arrays, or plain mappings")
        return True
    entries.append(
        _Entry(
            ordinal=state.param_count,
            raw_key=_display_object_path(object_path),
            raw_value=scalar,
            direct=True,
            object_path=object_path,
        )
    )
    return True


def _flatten_mapping(
    mapping: Mapping,
    path: Tuple[Any, ...],
    state: _State,
    entries: List[_Entry],
    active: set,
    seen: dict,
) -> None:
    if state.limit_hit:
        return
    if len(path) > state.policy.max_depth + 1:
        _error(state, ERROR_CODES["NESTING_TOO_DEEP"], "parameter nesting exceeds the configured maximum depth", _display_object_path(path))
        return
    identity = id(mapping)
    if identity in active:
        _error(state, ERROR_CODES["INVALID_INPUT"], "mapping input must not contain cyclic references", _display_object_path(path))
        return
    if identity in seen:
        _error(state, ERROR_CODES["INVALID_INPUT"], "mapping input must be a tree without shared mutable references", _display_object_path(path))
        return
    seen[identity] = mapping
    active.add(identity)
    try:
        try:
            iterator = iter(mapping.items())
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "mapping input could not be read safely", _display_object_path(path))
            return
        try:
            for key, child in iterator:
                if state.limit_hit:
                    break
                state.input_key_count += 1
                if state.input_key_count > state.policy.max_params * (state.policy.max_depth + 2):
                    _error(state, ERROR_CODES["TOO_MANY_PARAMS"], "mapping key count exceeds the configured input bound")
                    state.limit_hit = True
                    break
                if not isinstance(key, str):
                    _error(state, ERROR_CODES["INVALID_INPUT"], "mapping keys must be strings")
                    continue
                try:
                    if type(key) is not str and str.__len__(key) > state.policy.max_key_length:
                        _error(state, ERROR_CODES["KEY_TOO_LONG"], "parameter key exceeds the configured byte length")
                        continue
                    key = exact_string(key)
                except Exception:
                    _error(state, ERROR_CODES["INVALID_INPUT"], "mapping keys could not be read safely")
                    continue
                child_path = path + (key,)
                if isinstance(child, Mapping):
                    _flatten_mapping(child, child_path, state, entries, active, seen)
                    continue
                if isinstance(child, (list, tuple)):
                    try:
                        child_length = len(child)
                    except Exception:
                        _error(state, ERROR_CODES["INVALID_INPUT"], "array input length could not be read safely", key)
                        continue
                    if child_length > state.policy.max_array_length:
                        _error(state, ERROR_CODES["SPARSE_ARRAY"], "array input exceeds the configured maximum length", key)
                        continue
                    try:
                        for index, item in enumerate(child):
                            if not _append_object_entry(state, entries, child_path + (index,), item):
                                break
                    except Exception:
                        _error(state, ERROR_CODES["INVALID_INPUT"], "array input failed while being read", key)
                    continue
                if not _append_object_entry(state, entries, child_path, child):
                    break
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "mapping input failed while being read", _display_object_path(path))
    finally:
        active.discard(identity)


def _accumulate_entry_bytes(entries: List[_Entry], maximum: int) -> int:
    total = 0
    for entry in entries:
        for value in (entry.raw_key, entry.raw_value):
            remaining = maximum + 1 - total
            if remaining <= 0:
                return maximum + 1
            total += utf8_byte_length_capped(value, remaining)
            if total > maximum:
                return total
        total += 1
    return total


def _consume_mapping_input(mapping: Mapping, state: _State) -> List[_Entry]:
    entries: List[_Entry] = []
    try:
        _flatten_mapping(mapping, tuple(), state, entries, set(), {})
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "mapping input failed while being read")
    byte_length = _accumulate_entry_bytes(entries, state.policy.max_bytes)
    state.byte_length = byte_length
    if byte_length > state.policy.max_bytes:
        _error(state, ERROR_CODES["QUERY_TOO_LARGE"], "query byte length exceeds the configured maximum")
    return entries


def _consume_pair_items(pairs: Iterable, state: _State) -> List[_Entry]:
    entries: List[_Entry] = []
    try:
        iterator = iter(pairs)
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "parameter input must be a mapping or iterable of pairs")
        return entries
    try:
        for pair in iterator:
            state.param_count += 1
            if state.param_count > state.policy.max_params:
                if not state.limit_hit:
                    _error(state, ERROR_CODES["TOO_MANY_PARAMS"], "query parameter count exceeds the configured maximum")
                    state.limit_hit = True
                break
            try:
                key, value = pair
            except (TypeError, ValueError):
                _error(state, ERROR_CODES["INVALID_INPUT"], "iterable input must contain two item key value pairs")
                continue
            if not isinstance(key, str):
                _error(state, ERROR_CODES["INVALID_INPUT"], "parameter pair keys must be strings")
                continue
            try:
                if type(key) is not str and str.__len__(key) > state.policy.max_key_length:
                    _error(state, ERROR_CODES["KEY_TOO_LONG"], "parameter key exceeds the configured byte length")
                    continue
                key = exact_string(key)
            except Exception:
                _error(state, ERROR_CODES["INVALID_INPUT"], "parameter pair keys could not be read safely")
                continue
            if _str_subclass_exceeds_limit(value, state.policy.max_value_length):
                _error(state, ERROR_CODES["VALUE_TOO_LONG"], "parameter value exceeds the configured byte length", key)
                continue
            scalar = _scalar_or_error(value)
            if scalar is None:
                _error(state, ERROR_CODES["INVALID_INPUT"], "parameter pair values must be scalar query values", key)
                continue
            entries.append(
                _Entry(
                    ordinal=state.param_count,
                    raw_key=key,
                    raw_value=scalar,
                    direct=True,
                    object_path=(key,),
                )
            )
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "parameter input iterator failed while being read")
    byte_length = _accumulate_entry_bytes(entries, state.policy.max_bytes)
    state.byte_length = byte_length
    if byte_length > state.policy.max_bytes:
        _error(state, ERROR_CODES["QUERY_TOO_LARGE"], "query byte length exceeds the configured maximum")
    return entries


def _framework_lists(input_value: Any, state: _State) -> Optional[Iterable]:
    try:
        lists = getattr(input_value, "lists", None)
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "framework parameter object could not be read safely")
        return iter(())
    if callable(lists):
        def generate_pairs():
            for key, values in lists():
                if isinstance(values, (list, tuple)):
                    for value in values:
                        yield key, value
                else:
                    yield key, values

        return generate_pairs()
    try:
        multi_items = getattr(input_value, "multi_items", None)
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "framework parameter object could not be read safely")
        return iter(())
    if callable(multi_items):
        try:
            return iter(multi_items())
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "framework parameter object could not be read safely")
            return iter(())
    return None


def _looks_like_asgi_scope(input_value: Any) -> bool:
    return (
        isinstance(input_value, Mapping)
        and input_value.get("type") in ("http", "websocket")
        # ASGI carries bytes. Parsed parameters are text, so a caller cannot
        # hide other parameters behind ?type=http&query_string=.
        and isinstance(input_value.get("query_string"), bytes)
    )


def _looks_like_wsgi_environ(input_value: Any) -> bool:
    if not isinstance(input_value, Mapping):
        return False
    # PEP 3333 permits servers to omit QUERY_STRING on requests without a query.
    version = input_value.get("wsgi.version")
    if type(version) is tuple and version == (1, 0) and callable(getattr(input_value.get("wsgi.input"), "read", None)):
        return True
    if "QUERY_STRING" not in input_value:
        return False
    for index, key in enumerate(input_value.keys()):
        if index >= 128:
            return False
        # PEP 3333 requires wsgi.version as the tuple (1, 0) and wsgi.input as a
        # stream. Parsed parameters, also from JSON, hold neither.
        if isinstance(key, str) and key.startswith("wsgi."):
            value = input_value[key]
            if isinstance(value, tuple):
                if value and all(type(item) is int for item in value):
                    return True
            elif value is not None and not isinstance(value, (str, bytes, int, float, list, Mapping)):
                return True
    return False


def audit_params(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> QueryAuditResult:
    """Audit framework query mappings, pair iterables, WSGI environ, or ASGI scope.

    Flask and Django style multidicts are read through lists(). Starlette style
    query mappings are read through multi_items(). Plain mappings are treated as
    structured nested query trees. No framework package is imported or required.
    """

    resolved_policy = normalize_policy(policy, **policy_overrides)
    state = _State(resolved_policy)
    try:
        asgi_scope = _looks_like_asgi_scope(input_value)
        wsgi_environ = False if asgi_scope else _looks_like_wsgi_environ(input_value)
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "framework input object could not be inspected safely")
        return _finish_analysis([], state, schema)

    if asgi_scope:
        try:
            query_string = input_value.get("query_string", b"")
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "ASGI query string could not be read safely")
            return _finish_analysis([], state, schema)
        return audit_query(query_string, policy=resolved_policy, schema=schema)
    if wsgi_environ:
        try:
            query_string = input_value.get("QUERY_STRING", "")
        except Exception:
            _error(state, ERROR_CODES["INVALID_INPUT"], "WSGI query string could not be read safely")
            return _finish_analysis([], state, schema)
        if type(query_string) is str:
            # PEP 3333 carries the raw request bytes as a latin-1 native string.
            try:
                query_string = query_string.encode("latin-1")
            except UnicodeEncodeError:
                pass
        return audit_query(query_string, policy=resolved_policy, schema=schema)

    try:
        framework_pairs = _framework_lists(input_value, state)
        if framework_pairs is not None:
            entries = _consume_pair_items(framework_pairs, state)
        elif isinstance(input_value, Mapping):
            entries = _consume_mapping_input(input_value, state)
        elif isinstance(input_value, (str, bytes)):
            return audit_query(input_value, policy=resolved_policy, schema=schema)
        else:
            entries = _consume_pair_items(input_value, state)
    except Exception:
        _error(state, ERROR_CODES["INVALID_INPUT"], "parameter input object failed while being read")
        entries = []
    return _finish_analysis(entries, state, schema)


def _first_error(result: QueryAuditResult) -> Optional[QueryFinding]:
    found = result.first_error()
    if found is not None:
        return found
    if result.stats.truncated_findings:
        return QueryFinding(
            code=ERROR_CODES["INCOMPLETE_AUDIT"],
            severity="error",
            message="finding cap was reached, so the audit is incomplete",
        )
    return None


def parse_query(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> FrozenDict:
    """Strictly parse a query string or raise QueryValidationError."""

    result = audit_query(input_value, policy=policy, schema=schema, **policy_overrides)
    failure = _first_error(result)
    if failure is not None:
        error_type = QueryInputError if failure.code == ERROR_CODES["INVALID_INPUT"] else QueryValidationError
        raise error_type(failure.code, failure.message, failure.param, failure.index)
    return result.params


def validate_query(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> QueryAuditResult:
    """Alias for audit_query for callers that prefer validation terminology."""

    return audit_query(input_value, policy=policy, schema=schema, **policy_overrides)


def is_safe_query(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> bool:
    try:
        return audit_query(input_value, policy=policy, schema=schema, **policy_overrides).ok
    except QueryCageError:
        return False


def _audit_any(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> QueryAuditResult:
    if isinstance(input_value, (str, bytes)):
        return audit_query(input_value, policy=policy, schema=schema, **policy_overrides)
    return audit_params(input_value, policy=policy, schema=schema, **policy_overrides)


def _empty_sanitized_result(policy: QueryPolicy, schema: Any, removed: Sequence[str], changed: bool) -> QueryAuditResult:
    final = audit_query("", policy=policy, schema=schema)
    return QueryAuditResult(
        ok=final.ok,
        params=final.params,
        findings=final.findings,
        stats=final.stats,
        policy=final.policy,
        canonical_query="",
        removed_params=tuple(sorted(set(removed))),
        changed=changed,
    )


def sanitize_query(input_value: Any, policy: Any = None, schema: Any = None, **policy_overrides: Any) -> QueryAuditResult:
    """Remove implicated parameters and return a safe canonical query result.

    Sanitization is fail closed. Global bound violations produce an empty query.
    Parameter specific violations remove the implicated top-level key rather
    than guessing which conflicting value an application intended.
    """

    resolved_policy = normalize_policy(policy, **policy_overrides)
    initial = _audit_any(input_value, policy=resolved_policy, schema=schema)
    initial_keys = set(initial.params.keys())
    implicated_roots = set()
    case_collision_folded = set()
    global_error = initial.stats.truncated_findings
    for finding in initial.findings:
        if finding.severity != "error":
            continue
        if finding.param:
            root = root_for_param(finding.param, resolved_policy)
            implicated_roots.add(root)
            if finding.code == ERROR_CODES["CASE_COLLISION"] and root:
                case_collision_folded.add(root.casefold())
        else:
            global_error = True
    if case_collision_folded:
        for key in initial_keys:
            if key.casefold() in case_collision_folded:
                implicated_roots.add(key)
    candidates = initial_keys | {root for root in implicated_roots if root}

    if global_error:
        if isinstance(input_value, bytes):
            had_input = bytes.__len__(input_value) > 0
        elif isinstance(input_value, str):
            had_input = str.__len__(input_value) > 0
        elif input_value is None:
            had_input = False
        else:
            had_input = True
        return _empty_sanitized_result(resolved_policy, schema, candidates, bool(candidates) or had_input)

    working = mutable_copy(initial.params)
    for root in list(working):
        try:
            serialize_tree({root: working[root]})
        except (TypeError, ValueError, UnicodeEncodeError):
            implicated_roots.add(root)
        if root in implicated_roots:
            del working[root]
    try:
        canonical = serialize_tree(working)
    except (TypeError, ValueError, UnicodeEncodeError):
        canonical = ""
    final = audit_query(canonical, policy=resolved_policy, schema=schema)
    if not final.ok:
        return _empty_sanitized_result(resolved_policy, schema, candidates, True)
    final_keys = set(final.params.keys())
    removed = sorted(root for root in candidates if root not in final_keys)
    changed = bool(removed) or canonical != initial.canonical_query
    return QueryAuditResult(
        ok=final.ok,
        params=final.params,
        findings=final.findings,
        stats=final.stats,
        policy=final.policy,
        canonical_query=final.canonical_query,
        removed_params=tuple(removed),
        changed=changed,
    )
