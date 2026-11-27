"""Small immutable containers used by public audit results."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Iterator, Tuple


class FrozenDict(Mapping):
    """A hashable immutable string-keyed mapping.

    The implementation intentionally uses only the standard library. It copies
    input entries once at construction and exposes no mutation API.
    """

    __slots__ = ("_items", "_map")

    def __init__(self, items: Any = ()) -> None:
        if isinstance(items, Mapping):
            iterable = items.items()
        else:
            iterable = items
        pairs = []
        seen = set()
        for key, value in iterable:
            if not isinstance(key, str):
                raise TypeError("FrozenDict keys must be strings")
            if key in seen:
                raise ValueError("FrozenDict keys must be unique")
            seen.add(key)
            pairs.append((key, deep_freeze(value)))
        self._items = tuple(pairs)
        self._map = dict(pairs)

    def __getitem__(self, key: str) -> Any:
        return self._map[key]

    def __iter__(self) -> Iterator[str]:
        return (key for key, _ in self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, key: object) -> bool:
        return key in self._map

    def __repr__(self) -> str:
        return "FrozenDict(" + repr(dict(self._items)) + ")"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, FrozenDict):
            return dict(self._items) == dict(other._items)
        if isinstance(other, Mapping):
            return dict(self._items) == dict(other.items())
        return False

    def __hash__(self) -> int:
        return hash(frozenset(self._items))

    def copy(self) -> "FrozenDict":
        return self

    def to_dict(self) -> dict:
        return {key: thaw(value) for key, value in self._items}


def deep_freeze(value: Any) -> Any:
    if isinstance(value, FrozenDict):
        return value
    if isinstance(value, Mapping):
        return FrozenDict(value.items())
    if isinstance(value, (list, tuple)):
        return tuple(deep_freeze(item) for item in value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError("unsupported mutable or non-scalar value type: " + type(value).__name__)


def thaw(value: Any) -> Any:
    if isinstance(value, FrozenDict):
        return value.to_dict()
    if isinstance(value, Mapping):
        return {key: thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw(item) for item in value]
    if isinstance(value, list):
        return [thaw(item) for item in value]
    return value


def mutable_copy(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: mutable_copy(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mutable_copy(item) for item in value]
    return value
