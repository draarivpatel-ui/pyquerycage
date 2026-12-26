"""Reusable policy-bound facade."""
from __future__ import annotations

from typing import Any, Optional

from ._immutable import FrozenDict
from .core import audit_params, audit_query, is_safe_query, parse_query, sanitize_query, validate_query
from .model import QueryAuditResult
from .policy import normalize_policy
from .serializer import serialize_query


class QueryCage:
    """Reusable facade binding one immutable policy to all firewall operations."""

    def __init__(self, policy: Any = None, preset: Optional[str] = None, **overrides: Any) -> None:
        self.policy = normalize_policy(policy, preset=preset, **overrides)

    def audit(self, input_value: Any, schema: Any = None) -> QueryAuditResult:
        return audit_query(input_value, policy=self.policy, schema=schema)

    def audit_params(self, input_value: Any, schema: Any = None) -> QueryAuditResult:
        return audit_params(input_value, policy=self.policy, schema=schema)

    def parse(self, input_value: Any, schema: Any = None) -> FrozenDict:
        return parse_query(input_value, policy=self.policy, schema=schema)

    def validate(self, input_value: Any, schema: Any = None) -> QueryAuditResult:
        return validate_query(input_value, policy=self.policy, schema=schema)

    def is_safe(self, input_value: Any, schema: Any = None) -> bool:
        return is_safe_query(input_value, policy=self.policy, schema=schema)

    def sanitize(self, input_value: Any, schema: Any = None) -> QueryAuditResult:
        return sanitize_query(input_value, policy=self.policy, schema=schema)

    def serialize(self, params: Any) -> str:
        return serialize_query(params, policy=self.policy)


def create_query_cage(policy: Any = None, preset: Optional[str] = None, **overrides: Any) -> QueryCage:
    return QueryCage(policy, preset=preset, **overrides)
