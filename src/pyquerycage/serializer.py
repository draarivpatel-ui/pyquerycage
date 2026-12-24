"""Public safe canonical query serializer."""
from __future__ import annotations

from typing import Any

from ._canonical import serialize_tree
from .core import _first_error, audit_params
from .errors import ERROR_CODES, QuerySerializationError


def serialize_query(params: Any, policy: Any = None, **policy_overrides: Any) -> str:
    """Serialize a parameter mapping to canonical RFC 3986 form.

    The input is first passed through the same security audit as audit_params.
    If validation fails, QuerySerializationError is raised and no partially
    serialized output is returned.
    """

    result = audit_params(params, policy=policy, **policy_overrides)
    failure = _first_error(result)
    if failure is not None:
        raise QuerySerializationError(failure.code, failure.message, failure.param, failure.index)
    try:
        return serialize_tree(result.params)
    except Exception as error:
        raise QuerySerializationError(ERROR_CODES["SERIALIZATION_ERROR"], "query parameters cannot be safely serialized") from error
