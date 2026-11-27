"""Immutable query security policies and preset resolution."""
from __future__ import annotations

from dataclasses import dataclass, replace as dataclass_replace
from typing import Any, Mapping, Optional, Tuple

from ._text import first_forbidden_character
from .errors import ERROR_CODES, QueryPolicyError

_POLICY_ERROR = ERROR_CODES["INVALID_POLICY"]
_UNKNOWN_POLICY = ERROR_CODES["UNKNOWN_POLICY"]
_DUPLICATE_POLICIES = ("reject", "first", "last", "allow_list")
_POLICY_FIELDS = (
    "name",
    "max_bytes",
    "max_params",
    "max_key_length",
    "max_value_length",
    "max_depth",
    "max_array_index",
    "max_array_length",
    "max_findings",
    "duplicate_policy",
    "duplicate_allowlist",
    "allow_brackets",
    "allow_dot_notation",
    "allow_arrays",
    "array_param_allowlist",
    "reject_nosql_operators",
    "reject_secrets",
    "reject_semicolons",
    "reject_fragments",
    "reject_double_encoding",
    "reject_key_collisions",
    "reject_case_collisions",
    "reject_scalar_array_confusion",
    "strict_key_names",
    "allowed_params",
    "blocked_params",
    "block_private_keys",
    "block_prototype_keys",
    "block_mongo_dot_paths",
)
_BOOLEAN_FIELDS = (
    "allow_brackets",
    "allow_dot_notation",
    "allow_arrays",
    "reject_nosql_operators",
    "reject_secrets",
    "reject_semicolons",
    "reject_fragments",
    "reject_double_encoding",
    "reject_key_collisions",
    "reject_case_collisions",
    "reject_scalar_array_confusion",
    "strict_key_names",
    "block_private_keys",
    "block_prototype_keys",
    "block_mongo_dot_paths",
)


def _policy_error(detail: str, field: str) -> None:
    raise QueryPolicyError(_POLICY_ERROR, detail, field)


def _integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        _policy_error(field + " must be an integer from " + str(minimum) + " to " + str(maximum), field)
    return value


def _string_tuple(value: Any, field: str, allow_none: bool = False) -> Optional[Tuple[str, ...]]:
    if value is None and allow_none:
        return None
    if isinstance(value, str) or not isinstance(value, (tuple, list, frozenset, set)):
        _policy_error(field + " must be a tuple or list of strings", field)
    output = []
    seen = set()
    for item in value:
        if not isinstance(item, str) or not item or len(item) > 256:
            _policy_error(field + " entries must be non-empty strings of at most 256 characters", field)
        if first_forbidden_character(item)[0] >= 0:
            _policy_error(field + " entries must not contain control or format characters", field)
        if item not in seen:
            output.append(item)
            seen.add(item)
    if len(output) > 512:
        _policy_error(field + " cannot contain more than 512 entries", field)
    return tuple(output)


@dataclass(frozen=True)
class QueryPolicy:
    """Immutable bounded query firewall policy."""

    name: str = "custom"
    max_bytes: int = 8192
    max_params: int = 64
    max_key_length: int = 128
    max_value_length: int = 1024
    max_depth: int = 2
    max_array_index: int = 99
    max_array_length: int = 100
    max_findings: int = 100
    duplicate_policy: str = "reject"
    duplicate_allowlist: Tuple[str, ...] = ()
    allow_brackets: bool = True
    allow_dot_notation: bool = False
    allow_arrays: bool = True
    array_param_allowlist: Optional[Tuple[str, ...]] = None
    reject_nosql_operators: bool = True
    reject_secrets: bool = True
    reject_semicolons: bool = True
    reject_fragments: bool = True
    reject_double_encoding: bool = True
    reject_key_collisions: bool = True
    reject_case_collisions: bool = True
    reject_scalar_array_confusion: bool = True
    strict_key_names: bool = False
    allowed_params: Optional[Tuple[str, ...]] = None
    blocked_params: Tuple[str, ...] = ()
    block_private_keys: bool = True
    block_prototype_keys: bool = True
    block_mongo_dot_paths: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not 1 <= len(self.name) <= 48:
            _policy_error("policy name must be a string of 1 to 48 characters", "name")
        if first_forbidden_character(self.name)[0] >= 0 or any(char in self.name for char in "\t\r\n"):
            _policy_error("policy name must be terminal safe", "name")
        object.__setattr__(self, "max_bytes", _integer(self.max_bytes, "max_bytes", 1, 1024 * 1024))
        object.__setattr__(self, "max_params", _integer(self.max_params, "max_params", 1, 100000))
        object.__setattr__(self, "max_key_length", _integer(self.max_key_length, "max_key_length", 1, 4096))
        object.__setattr__(self, "max_value_length", _integer(self.max_value_length, "max_value_length", 1, 262144))
        object.__setattr__(self, "max_depth", _integer(self.max_depth, "max_depth", 0, 32))
        object.__setattr__(self, "max_array_index", _integer(self.max_array_index, "max_array_index", 0, 100000))
        object.__setattr__(self, "max_array_length", _integer(self.max_array_length, "max_array_length", 1, 100000))
        object.__setattr__(self, "max_findings", _integer(self.max_findings, "max_findings", 1, 1000))
        duplicate_policy = self.duplicate_policy
        if duplicate_policy == "allowlist":
            duplicate_policy = "allow_list"
        if duplicate_policy not in _DUPLICATE_POLICIES:
            _policy_error("duplicate_policy must be reject, first, last, or allow_list", "duplicate_policy")
        object.__setattr__(self, "duplicate_policy", duplicate_policy)
        for field in _BOOLEAN_FIELDS:
            if type(getattr(self, field)) is not bool:
                _policy_error(field + " must be boolean", field)
        object.__setattr__(self, "duplicate_allowlist", _string_tuple(self.duplicate_allowlist, "duplicate_allowlist"))
        object.__setattr__(self, "array_param_allowlist", _string_tuple(self.array_param_allowlist, "array_param_allowlist", True))
        object.__setattr__(self, "allowed_params", _string_tuple(self.allowed_params, "allowed_params", True))
        object.__setattr__(self, "blocked_params", _string_tuple(self.blocked_params, "blocked_params"))
        if self.max_array_length > self.max_array_index + 1:
            _policy_error("max_array_length cannot exceed max_array_index plus one", "max_array_length")
        if self.max_key_length > self.max_bytes:
            _policy_error("max_key_length cannot exceed max_bytes", "max_key_length")
        if self.max_value_length > self.max_bytes:
            _policy_error("max_value_length cannot exceed max_bytes", "max_value_length")

    def replace(self, **overrides: Any) -> "QueryPolicy":
        unknown = sorted(set(overrides) - set(_POLICY_FIELDS))
        if unknown:
            raise QueryPolicyError(_POLICY_ERROR, "unknown policy field", unknown[0])
        try:
            return dataclass_replace(self, **overrides)
        except TypeError as error:
            raise QueryPolicyError(_POLICY_ERROR, "invalid policy override", str(error)) from error

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "max_bytes": self.max_bytes,
            "max_params": self.max_params,
            "max_key_length": self.max_key_length,
            "max_value_length": self.max_value_length,
            "max_depth": self.max_depth,
            "max_array_index": self.max_array_index,
            "max_array_length": self.max_array_length,
            "max_findings": self.max_findings,
            "duplicate_policy": self.duplicate_policy,
            "duplicate_allowlist": list(self.duplicate_allowlist),
            "allow_brackets": self.allow_brackets,
            "allow_dot_notation": self.allow_dot_notation,
            "allow_arrays": self.allow_arrays,
            "array_param_allowlist": None if self.array_param_allowlist is None else list(self.array_param_allowlist),
            "reject_nosql_operators": self.reject_nosql_operators,
            "reject_secrets": self.reject_secrets,
            "reject_semicolons": self.reject_semicolons,
            "reject_fragments": self.reject_fragments,
            "reject_double_encoding": self.reject_double_encoding,
            "reject_key_collisions": self.reject_key_collisions,
            "reject_case_collisions": self.reject_case_collisions,
            "reject_scalar_array_confusion": self.reject_scalar_array_confusion,
            "strict_key_names": self.strict_key_names,
            "allowed_params": None if self.allowed_params is None else list(self.allowed_params),
            "blocked_params": list(self.blocked_params),
            "block_private_keys": self.block_private_keys,
            "block_prototype_keys": self.block_prototype_keys,
            "block_mongo_dot_paths": self.block_mongo_dot_paths,
        }


STRICT_POLICY = QueryPolicy(
    name="strict",
    max_bytes=4096,
    max_params=32,
    max_key_length=96,
    max_value_length=512,
    max_depth=0,
    max_array_index=20,
    max_array_length=20,
    allow_brackets=False,
    allow_arrays=False,
    strict_key_names=True,
)

REST_API_POLICY = QueryPolicy(
    name="rest-api",
    max_bytes=8192,
    max_params=64,
    max_key_length=128,
    max_value_length=1024,
    max_depth=2,
    max_array_index=99,
    max_array_length=100,
    allow_brackets=True,
    allow_arrays=True,
    strict_key_names=False,
)

SEARCH_POLICY = QueryPolicy(
    name="search",
    max_bytes=12288,
    max_params=96,
    max_key_length=128,
    max_value_length=2048,
    max_depth=3,
    max_array_index=99,
    max_array_length=100,
    allow_brackets=True,
    allow_arrays=True,
    strict_key_names=False,
)

OAUTH_CALLBACK_POLICY = QueryPolicy(
    name="oauth-callback",
    max_bytes=4096,
    max_params=24,
    max_key_length=96,
    max_value_length=2048,
    max_depth=0,
    max_array_index=0,
    max_array_length=1,
    allow_brackets=False,
    allow_arrays=False,
    strict_key_names=True,
)

DEFAULT_POLICY = STRICT_POLICY
_POLICY_PRESETS = {
    "strict": STRICT_POLICY,
    "rest-api": REST_API_POLICY,
    "rest_api": REST_API_POLICY,
    "search": SEARCH_POLICY,
    "oauth-callback": OAUTH_CALLBACK_POLICY,
    "oauth_callback": OAUTH_CALLBACK_POLICY,
}


def get_policy(name: str) -> QueryPolicy:
    if not isinstance(name, str) or name not in _POLICY_PRESETS:
        detail = "unknown query policy preset"
        raise QueryPolicyError(_UNKNOWN_POLICY, detail, name if isinstance(name, str) else None)
    return _POLICY_PRESETS[name]


def normalize_policy(policy: Any = None, preset: Optional[str] = None, **overrides: Any) -> QueryPolicy:
    base_name = preset or "strict"
    if policy is None:
        base = get_policy(base_name)
    elif isinstance(policy, str):
        base = get_policy(policy)
    elif isinstance(policy, QueryPolicy):
        base = policy
    elif isinstance(policy, Mapping):
        data = dict(policy)
        embedded_preset = data.pop("preset", None)
        if embedded_preset is not None:
            if not isinstance(embedded_preset, str):
                raise QueryPolicyError(_POLICY_ERROR, "policy preset must be a string", "preset")
            base = get_policy(embedded_preset)
        elif preset is not None:
            base = get_policy(preset)
        else:
            base = STRICT_POLICY
        unknown = sorted(set(data) - set(_POLICY_FIELDS))
        if unknown:
            raise QueryPolicyError(_POLICY_ERROR, "unknown policy field", unknown[0])
        base = base.replace(**data)
    else:
        raise QueryPolicyError(_POLICY_ERROR, "policy must be a preset name, mapping, QueryPolicy, or None")
    if overrides:
        base = base.replace(**overrides)
    return base


def policy_names() -> Tuple[str, ...]:
    return tuple(sorted(_POLICY_PRESETS))
