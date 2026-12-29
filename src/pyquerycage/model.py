"""Immutable public result models for pyquerycage."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Tuple

from ._immutable import FrozenDict, thaw
from .policy import QueryPolicy


@dataclass(frozen=True)
class QueryFinding:
    """One immutable security finding.

    Severity is error, warning, or info. Error findings make an audit fail closed.
    Findings never include parameter values, so reports are safe to log.
    """

    code: str
    severity: str
    message: str
    param: Optional[str] = None
    index: Optional[int] = None
    path: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.code, str) or not self.code.startswith("PYQUERYCAGE_"):
            raise ValueError("finding code must be a PYQUERYCAGE_* string")
        if self.severity not in ("error", "warning", "info"):
            raise ValueError("finding severity must be error, warning, or info")
        if not isinstance(self.message, str) or not self.message:
            raise ValueError("finding message must be a non-empty string")
        if self.param is not None and not isinstance(self.param, str):
            raise ValueError("finding param must be a string or None")
        if self.index is not None and (type(self.index) is not int or self.index < 0):
            raise ValueError("finding index must be a non-negative integer or None")
        object.__setattr__(self, "path", tuple(str(part) for part in self.path))

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "param": self.param,
            "index": self.index,
            "path": list(self.path),
        }


@dataclass(frozen=True)
class QueryStats:
    """Bounded accounting for one audit."""

    byte_length: int = 0
    param_count: int = 0
    entry_count: int = 0
    max_depth_observed: int = 0
    truncated_findings: bool = False
    duplicate_count: int = 0
    array_count: int = 0

    def __post_init__(self) -> None:
        for field_name in ("byte_length", "param_count", "entry_count", "max_depth_observed", "duplicate_count", "array_count"):
            value = getattr(self, field_name)
            if type(value) is not int or value < 0:
                raise ValueError(field_name + " must be a non-negative integer")
        if type(self.truncated_findings) is not bool:
            raise ValueError("truncated_findings must be boolean")

    def to_dict(self) -> dict:
        return {
            "byte_length": self.byte_length,
            "param_count": self.param_count,
            "entry_count": self.entry_count,
            "max_depth_observed": self.max_depth_observed,
            "truncated_findings": self.truncated_findings,
            "duplicate_count": self.duplicate_count,
            "array_count": self.array_count,
        }


@dataclass(frozen=True)
class QueryAuditResult:
    """Immutable non-throwing audit result returned by audit helpers."""

    ok: bool
    params: Mapping[str, Any]
    findings: Tuple[QueryFinding, ...]
    stats: QueryStats
    policy: QueryPolicy
    canonical_query: str = ""
    removed_params: Tuple[str, ...] = ()
    changed: bool = False

    def __post_init__(self) -> None:
        if type(self.ok) is not bool or type(self.changed) is not bool:
            raise ValueError("result flags must be boolean")
        if not isinstance(self.params, FrozenDict):
            object.__setattr__(self, "params", FrozenDict(self.params))
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "removed_params", tuple(self.removed_params))
        if not isinstance(self.stats, QueryStats):
            raise ValueError("stats must be a QueryStats instance")
        if not isinstance(self.canonical_query, str):
            raise ValueError("canonical_query must be a string")
        for finding in self.findings:
            if not isinstance(finding, QueryFinding):
                raise ValueError("findings must contain QueryFinding instances")

    @property
    def safe(self) -> bool:
        return self.ok

    @property
    def error_count(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "warning")

    def first_error(self) -> Optional[QueryFinding]:
        for finding in self.findings:
            if finding.severity == "error":
                return finding
        return None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "safe": self.ok,
            "params": thaw(self.params),
            "findings": [finding.to_dict() for finding in self.findings],
            "counts": {"errors": self.error_count, "warnings": self.warning_count},
            "stats": self.stats.to_dict(),
            "policy": self.policy.to_dict() if hasattr(self.policy, "to_dict") else str(self.policy),
            "canonical_query": self.canonical_query,
            "removed_params": list(self.removed_params),
            "changed": self.changed,
        }
