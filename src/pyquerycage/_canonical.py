"""Canonical RFC 3986 query tree serialization."""
from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any, List, Tuple

from ._text import encode_rfc3986, exact_string


def scalar_to_string(value: Any) -> str:
    """Convert a supported scalar query value to its canonical string form."""

    if isinstance(value, str):
        return exact_string(value)
    if value is None:
        return ""
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int:
        return str(value)
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("non-finite floats are not valid query scalars")
        return repr(value)
    raise ValueError("unsupported query scalar type: " + type(value).__name__)


def _sorted_keys(mapping: Mapping) -> List[str]:
    keys = list(mapping.keys())
    return sorted(keys, key=lambda item: encode_rfc3986(item))


def serialize_tree(tree: Any) -> str:
    """Serialize a validated scalar, list, and mapping tree canonically.

    Keys are emitted in deterministic encoded-key order. Array order is stable
    because Python's sort is stable and the sort key is only the parameter key.
    Output uses uppercase percent triplets and leaves only RFC 3986 unreserved
    characters unescaped. It never uses plus for space and never adds a leading
    question mark.
    """

    pairs: List[Tuple[str, str]] = []

    def emit(prefix: str, node: Any) -> None:
        if isinstance(node, Mapping):
            for key in _sorted_keys(node):
                if not isinstance(key, str):
                    raise ValueError("query keys must be strings")
                if key.startswith("-") or (key.isascii() and key.isdigit()):
                    # a[0] would be read back as an array item.
                    raise ValueError("nested key looks like an array index")
                child_prefix = prefix + "%5B" + encode_rfc3986(key) + "%5D"
                emit(child_prefix, node[key])
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                if isinstance(item, (Mapping, list, tuple)):
                    raise ValueError("arrays may contain only scalar query values")
                pairs.append((prefix + "%5B%5D", encode_rfc3986(scalar_to_string(item))))
            return
        pairs.append((prefix, encode_rfc3986(scalar_to_string(node))))

    if not isinstance(tree, Mapping):
        raise ValueError("query tree must be a mapping")
    for root in _sorted_keys(tree):
        if not isinstance(root, str):
            raise ValueError("query keys must be strings")
        emit(encode_rfc3986(root), tree[root])
    pairs.sort(key=lambda pair: pair[0])
    return "&".join(key + "=" + value for key, value in pairs)
