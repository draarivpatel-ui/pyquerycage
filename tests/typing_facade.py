"""Run with mypy --strict on Python 3.11 or later."""

from typing import assert_type

from pyquerycage import FrozenDict, QueryAuditResult, QueryCage, create_query_cage

cage = assert_type(create_query_cage("rest-api"), QueryCage)
assert_type(cage.audit("page=1"), QueryAuditResult)
assert_type(cage.audit_params({"page": "1"}), QueryAuditResult)
assert_type(cage.validate("page=1"), QueryAuditResult)
assert_type(cage.sanitize("page=1"), QueryAuditResult)
assert_type(cage.parse("page=1"), FrozenDict)
assert_type(cage.is_safe("page=1"), bool)
assert_type(cage.serialize({"page": "1"}), str)
