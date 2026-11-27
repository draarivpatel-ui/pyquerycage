"""pyquerycage: zero-dependency query-string and parameter security firewall."""
from __future__ import annotations

__version__ = "1.0.0"
PYQUERYCAGE_VERSION = __version__

from ._immutable import FrozenDict
from ._text import neutralize_terminal
from .core import audit_params, audit_query, is_safe_query, parse_query, sanitize_query, validate_query
from .errors import (
    CODE,
    ERROR_CODES,
    PYQUERYCAGE_ERROR_CODES,
    QueryCageError,
    QueryInputError,
    QueryPolicyError,
    QuerySerializationError,
    QueryValidationError,
)
from .facade import QueryCage, create_query_cage
from .model import QueryAuditResult, QueryFinding, QueryStats
from .policy import (
    DEFAULT_POLICY,
    OAUTH_CALLBACK_POLICY,
    REST_API_POLICY,
    SEARCH_POLICY,
    STRICT_POLICY,
    QueryPolicy,
    get_policy,
    normalize_policy,
    policy_names,
)
from .schema import QueryFieldRule
from .serializer import serialize_query

__all__ = (
    "__version__",
    "PYQUERYCAGE_VERSION",
    "PYQUERYCAGE_ERROR_CODES",
    "ERROR_CODES",
    "CODE",
    "STRICT_POLICY",
    "REST_API_POLICY",
    "SEARCH_POLICY",
    "OAUTH_CALLBACK_POLICY",
    "DEFAULT_POLICY",
    "FrozenDict",
    "QueryCageError",
    "QueryInputError",
    "QueryPolicyError",
    "QuerySerializationError",
    "QueryValidationError",
    "QueryFinding",
    "QueryAuditResult",
    "QueryStats",
    "QueryPolicy",
    "QueryFieldRule",
    "QueryCage",
    "create_query_cage",
    "parse_query",
    "audit_query",
    "validate_query",
    "is_safe_query",
    "sanitize_query",
    "serialize_query",
    "audit_params",
    "get_policy",
    "normalize_policy",
    "policy_names",
    "neutralize_terminal",
)
