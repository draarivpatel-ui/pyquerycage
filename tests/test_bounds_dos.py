"""Bounded parser and denial-of-service resistance tests."""
from __future__ import annotations

import unittest

from pyquerycage import QueryPolicy, REST_API_POLICY, audit_query

from helpers import finding_codes


def _params(count):
    return "&".join("k" + str(index) + "=v" for index in range(count))


class TestBoundsAndDos(unittest.TestCase):
    def test_strict_param_boundary_32_passes(self):
        result = audit_query(_params(32), policy="strict")
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.stats.param_count, 32)

    def test_strict_param_boundary_33_fails(self):
        result = audit_query(_params(33), policy="strict")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_TOO_MANY_PARAMS", finding_codes(result))

    def test_custom_param_boundary_passes(self):
        policy = REST_API_POLICY.replace(max_params=2)
        result = audit_query("a=1&b=2", policy=policy)
        self.assertTrue(result.ok)

    def test_custom_param_boundary_fails(self):
        policy = REST_API_POLICY.replace(max_params=2)
        result = audit_query("a=1&b=2&c=3", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_TOO_MANY_PARAMS", finding_codes(result))

    def test_max_bytes_boundary_passes(self):
        policy = QueryPolicy(max_bytes=3, max_key_length=1, max_value_length=1, max_depth=0, max_array_index=0, max_array_length=1)
        result = audit_query("a=1", policy=policy)
        self.assertTrue(result.ok)

    def test_max_bytes_boundary_fails_closed_early(self):
        policy = QueryPolicy(max_bytes=3, max_key_length=1, max_value_length=1, max_depth=0, max_array_index=0, max_array_length=1)
        result = audit_query("a=11", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_QUERY_TOO_LARGE", finding_codes(result))
        self.assertEqual(result.stats.entry_count, 0)

    def test_key_length_boundary_passes(self):
        policy = REST_API_POLICY.replace(max_key_length=3)
        result = audit_query("abc=1", policy=policy)
        self.assertTrue(result.ok)

    def test_key_length_boundary_fails(self):
        policy = REST_API_POLICY.replace(max_key_length=3)
        result = audit_query("abcd=1", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_KEY_TOO_LONG", finding_codes(result))

    def test_value_length_boundary_passes(self):
        policy = REST_API_POLICY.replace(max_value_length=3)
        result = audit_query("a=abc", policy=policy)
        self.assertTrue(result.ok)

    def test_value_length_boundary_fails(self):
        policy = REST_API_POLICY.replace(max_value_length=3)
        result = audit_query("a=abcd", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_VALUE_TOO_LONG", finding_codes(result))

    def test_unicode_key_byte_length_not_character_length(self):
        policy = REST_API_POLICY.replace(max_key_length=3)
        result = audit_query("\u20ac=1", policy=policy)
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))

    def test_unicode_key_four_bytes_fails_three_byte_bound(self):
        policy = REST_API_POLICY.replace(max_key_length=3)
        result = audit_query("\U0001f40d=1", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_KEY_TOO_LONG", finding_codes(result))

    def test_nesting_depth_boundary_passes(self):
        result = audit_query("a[b][c]=1", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.stats.max_depth_observed, 2)

    def test_nesting_depth_boundary_fails(self):
        result = audit_query("a[b][c][d]=1", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_NESTING_TOO_DEEP", finding_codes(result))

    def test_custom_depth_zero_rejects_nested(self):
        policy = REST_API_POLICY.replace(max_depth=0)
        result = audit_query("a[b]=1", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_NESTING_TOO_DEEP", finding_codes(result))

    def test_sparse_array_bomb_rejected_before_allocation(self):
        result = audit_query("a[99999999]=1", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE", finding_codes(result))

    def test_sparse_array_hole_rejected(self):
        result = audit_query("a[1]=1", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_SPARSE_ARRAY", finding_codes(result))

    def test_empty_key_rejected(self):
        result = audit_query("=1", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_MALFORMED_KEY", finding_codes(result))

    def test_bare_key_is_empty_value(self):
        result = audit_query("bare", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["bare"], "")

    def test_finding_cap_truncates_and_fails_closed(self):
        policy = REST_API_POLICY.replace(max_findings=2)
        result = audit_query("%zz=1&%zz=2&%zz=3", policy=policy)
        self.assertFalse(result.ok)
        self.assertTrue(result.stats.truncated_findings)
        self.assertLessEqual(len(result.findings), 2)

    def test_empty_query_stats(self):
        result = audit_query("", policy="rest-api")
        self.assertEqual(result.stats.byte_length, 0)
        self.assertEqual(result.stats.param_count, 0)
        self.assertEqual(result.stats.entry_count, 0)

    def test_ten_thousand_params_at_explicit_bound(self):
        policy = REST_API_POLICY.replace(max_params=10000, max_bytes=100000, max_key_length=16, max_value_length=1)
        result = audit_query(_params(10000), policy=policy)
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings[:2]]))
        self.assertEqual(result.stats.param_count, 10000)

    def test_ten_thousand_one_params_rejected(self):
        policy = REST_API_POLICY.replace(max_params=10000, max_bytes=100000, max_key_length=16, max_value_length=1)
        result = audit_query(_params(10001), policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_TOO_MANY_PARAMS", finding_codes(result))


def _deep_key(depth):
    return "a" + "[b]" * depth + "=1"


def _make_depth_case(depth, expected_ok):
    def test(self):
        policy = REST_API_POLICY.replace(max_depth=8, max_key_length=128)
        result = audit_query(_deep_key(depth), policy=policy)
        self.assertEqual(result.ok, expected_ok, repr([f.to_dict() for f in result.findings]))
    return test


for _depth in range(0, 10):
    setattr(TestBoundsAndDos, "test_depth_matrix_%02d" % _depth, _make_depth_case(_depth, _depth <= 8))


def _make_index_case(index, expected_code):
    query = "a[" + str(index) + "]=1"
    def test(self):
        result = audit_query(query, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn(expected_code, finding_codes(result))
    return test


for _index, (_array_index, _code) in enumerate(
    [
        (21, "PYQUERYCAGE_SPARSE_ARRAY"),
        (50, "PYQUERYCAGE_SPARSE_ARRAY"),
        (99, "PYQUERYCAGE_SPARSE_ARRAY"),
        (100, "PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE"),
        (1000, "PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE"),
        (99999999, "PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE"),
    ]
):
    setattr(TestBoundsAndDos, "test_sparse_index_matrix_%02d" % _index, _make_index_case(_array_index, _code))

if __name__ == "__main__":
    unittest.main()
