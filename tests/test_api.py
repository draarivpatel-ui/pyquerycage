"""Public API, result model, immutability, and policy tests."""
from __future__ import annotations

import unittest
from dataclasses import FrozenInstanceError
from typing import get_type_hints

from pyquerycage import (
    CODE,
    DEFAULT_POLICY,
    ERROR_CODES,
    OAUTH_CALLBACK_POLICY,
    PYQUERYCAGE_VERSION,
    REST_API_POLICY,
    SEARCH_POLICY,
    STRICT_POLICY,
    QueryAuditResult,
    QueryCage,
    QueryCageError,
    QueryFinding,
    QueryPolicy,
    QueryPolicyError,
    QueryStats,
    QueryValidationError,
    audit_params,
    audit_query,
    create_query_cage,
    get_policy,
    is_safe_query,
    normalize_policy,
    parse_query,
    policy_names,
)
from pyquerycage._immutable import FrozenDict


class TestPublicApi(unittest.TestCase):
    def test_version_is_three_part_semver(self):
        self.assertEqual(PYQUERYCAGE_VERSION, "1.1.3")
        self.assertRegex(PYQUERYCAGE_VERSION, r"^[0-9]+\.[0-9]+\.[0-9]+$")

    def test_error_code_alias(self):
        self.assertIs(CODE, ERROR_CODES)

    def test_error_codes_are_prefixed(self):
        self.assertTrue(ERROR_CODES)
        for code in ERROR_CODES.values():
            self.assertTrue(code.startswith("PYQUERYCAGE_"), code)

    def test_policy_names_include_presets(self):
        names = policy_names()
        self.assertIn("strict", names)
        self.assertIn("rest-api", names)
        self.assertIn("search", names)
        self.assertIn("oauth-callback", names)

    def test_default_policy_is_strict(self):
        self.assertIs(DEFAULT_POLICY, STRICT_POLICY)

    def test_presets_are_distinct(self):
        self.assertIsNot(REST_API_POLICY, SEARCH_POLICY)
        self.assertIsNot(OAUTH_CALLBACK_POLICY, STRICT_POLICY)

    def test_policy_is_frozen(self):
        with self.assertRaises(FrozenInstanceError):
            STRICT_POLICY.max_params = 1

    def test_result_is_frozen(self):
        result = audit_query("a=1")
        with self.assertRaises(FrozenInstanceError):
            result.ok = False

    def test_result_policy_field_names_its_type(self):
        hints = get_type_hints(QueryAuditResult)
        self.assertIs(hints["policy"], QueryPolicy)

    def test_params_are_immutable_mapping(self):
        params = parse_query("a=1")
        self.assertIsInstance(params, FrozenDict)
        with self.assertRaises(TypeError):
            params["a"] = "2"

    def test_frozen_dict_equality_and_hash(self):
        left = FrozenDict({"a": "1"})
        right = FrozenDict((("a", "1"),))
        self.assertEqual(left, right)
        self.assertEqual(hash(left), hash(right))

    def test_frozen_dict_duplicate_pairs_rejected(self):
        with self.assertRaises(ValueError):
            FrozenDict((("a", "1"), ("a", "2")))

    def test_frozen_dict_rejects_non_string_key(self):
        with self.assertRaises(TypeError):
            FrozenDict(((1, "x"),))

    def test_parse_query_success(self):
        params = parse_query("a=1&b=two")
        self.assertEqual(params["a"], "1")
        self.assertEqual(params["b"], "two")

    def test_parse_query_raises_typed_error(self):
        with self.assertRaises(QueryValidationError) as caught:
            parse_query("a=1&a=2")
        self.assertEqual(caught.exception.code, "PYQUERYCAGE_DUPLICATE_PARAMETER")

    def test_audit_query_does_not_raise_on_bad_input(self):
        result = audit_query("%zz=1")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_ENCODING", {f.code for f in result.findings})

    def test_audit_query_invalid_type_fails_closed(self):
        result = audit_query(object())
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", {f.code for f in result.findings})

    def test_is_safe_query_true(self):
        self.assertTrue(is_safe_query("a=1"))

    def test_is_safe_query_false(self):
        self.assertFalse(is_safe_query("a=1&a=2"))

    def test_is_safe_query_invalid_policy_false(self):
        self.assertFalse(is_safe_query("a=1", policy={"unknown": True}))

    def test_get_policy_by_name(self):
        self.assertIs(get_policy("strict"), STRICT_POLICY)
        self.assertIs(get_policy("rest-api"), REST_API_POLICY)

    def test_get_policy_alias(self):
        self.assertIs(get_policy("rest_api"), REST_API_POLICY)

    def test_unknown_policy_raises(self):
        with self.assertRaises(QueryPolicyError):
            get_policy("missing")

    def test_normalize_policy_mapping(self):
        policy = normalize_policy({"preset": "rest-api", "max_params": 7})
        self.assertEqual(policy.max_params, 7)
        self.assertEqual(policy.name, "rest-api")

    def test_normalize_policy_rejects_unknown_field(self):
        with self.assertRaises(QueryPolicyError):
            normalize_policy({"not_a_field": True})

    def test_policy_replace(self):
        policy = REST_API_POLICY.replace(max_params=3)
        self.assertEqual(policy.max_params, 3)
        self.assertEqual(REST_API_POLICY.max_params, 64)

    def test_policy_rejects_bool_integer(self):
        with self.assertRaises(QueryPolicyError):
            QueryPolicy(max_params=True)

    def test_policy_rejects_bad_duplicate_policy(self):
        with self.assertRaises(QueryPolicyError):
            QueryPolicy(duplicate_policy="middle")

    def test_policy_normalizes_allowlist_alias(self):
        policy = QueryPolicy(duplicate_policy="allowlist")
        self.assertEqual(policy.duplicate_policy, "allow_list")

    def test_policy_rejects_array_bound_inversion(self):
        with self.assertRaises(QueryPolicyError):
            QueryPolicy(max_array_index=1, max_array_length=3)

    def test_policy_rejects_oversized_key_bound(self):
        with self.assertRaises(QueryPolicyError):
            QueryPolicy(max_bytes=10, max_key_length=20, max_value_length=5)

    def test_policy_to_dict(self):
        data = STRICT_POLICY.to_dict()
        self.assertEqual(data["name"], "strict")
        self.assertIsInstance(data["blocked_params"], list)

    def test_query_error_to_dict(self):
        error = QueryCageError("PYQUERYCAGE_INVALID_INPUT", "detail", "x", 2)
        data = error.to_dict()
        self.assertEqual(data["code"], "PYQUERYCAGE_INVALID_INPUT")
        self.assertEqual(data["param"], "x")
        self.assertEqual(data["index"], 2)

    def test_query_error_rejects_bad_code(self):
        with self.assertRaises(ValueError):
            QueryCageError("BAD", "detail")

    def test_query_finding_rejects_bad_severity(self):
        with self.assertRaises(ValueError):
            QueryFinding("PYQUERYCAGE_INVALID_INPUT", "fatal", "message")

    def test_query_stats_rejects_negative(self):
        with self.assertRaises(ValueError):
            QueryStats(byte_length=-1)

    def test_audit_result_to_dict_shape(self):
        result = audit_query("a=1")
        data = result.to_dict()
        self.assertTrue(data["ok"])
        self.assertEqual(data["params"], {"a": "1"})
        self.assertEqual(data["counts"], {"errors": 0, "warnings": 0})
        self.assertIn("policy", data)

    def test_audit_result_safe_alias(self):
        result = audit_query("a=1")
        self.assertEqual(result.safe, result.ok)

    def test_facade_bound_policy(self):
        cage = QueryCage("rest-api", max_params=2)
        self.assertTrue(cage.audit("a=1&b=2").ok)
        self.assertFalse(cage.audit("a=1&b=2&c=3").ok)

    def test_facade_parse_and_serialize(self):
        cage = create_query_cage("rest-api")
        self.assertEqual(cage.parse("a=1")["a"], "1")
        self.assertEqual(cage.serialize({"a": "1"}), "a=1")

    def test_facade_methods(self):
        cage = QueryCage("rest-api")
        self.assertTrue(cage.validate("a=1").ok)
        self.assertTrue(cage.is_safe("a=1"))
        self.assertTrue(cage.sanitize("a=1").ok)
        self.assertTrue(cage.audit_params({"a": "1"}).ok)

    def test_audit_result_canonical_query(self):
        result = audit_query("b=2&a=1")
        self.assertEqual(result.canonical_query, "a=1&b=2")

    def test_result_findings_are_tuple(self):
        result = audit_query("a=1&a=2")
        self.assertIsInstance(result.findings, tuple)
        self.assertGreaterEqual(len(result.findings), 1)

    def test_finding_contains_no_value(self):
        result = audit_query("a=verysecretvalue&a=other")
        rendered = repr([finding.to_dict() for finding in result.findings])
        self.assertNotIn("verysecretvalue", rendered)
        self.assertNotIn("other", rendered)

    def test_neutralized_finding_param(self):
        result = audit_query("bad\x07key=1", policy="rest-api")
        for finding in result.findings:
            if finding.param:
                self.assertNotIn("\x07", finding.param)


def _make_policy_bounds_case(index, kwargs):
    def test(self):
        with self.assertRaises(QueryPolicyError):
            QueryPolicy(**kwargs)
    return test


_POLICY_INVALID = [
    {"max_bytes": 0},
    {"max_bytes": 1024 * 1024 + 1},
    {"max_params": 0},
    {"max_params": 100001},
    {"max_key_length": 0},
    {"max_value_length": 0},
    {"max_depth": -1},
    {"max_depth": 33},
    {"max_array_index": -1},
    {"max_array_length": 0},
    {"max_findings": 0},
    {"max_findings": 1001},
    {"allow_arrays": 1},
    {"reject_nosql_operators": "yes"},
    {"duplicate_allowlist": "tag"},
    {"allowed_params": ("",)},
    {"blocked_params": ("x\x00",)},
]

for _index, _kwargs in enumerate(_POLICY_INVALID):
    setattr(TestPublicApi, "test_policy_invalid_%02d" % _index, _make_policy_bounds_case(_index, _kwargs))


if __name__ == "__main__":
    unittest.main()
