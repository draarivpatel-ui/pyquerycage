"""Deterministic parser fuzz invariant and differential tests."""
from __future__ import annotations

import random
import unittest

from pyquerycage import audit_params, audit_query, sanitize_query

_ALPHABET = "abcXYZ012%&=[]$.#;+_-$"
_POLICY = "rest-api"


def make_query(seed):
    rng = random.Random(seed)
    return "".join(rng.choice(_ALPHABET) for _ in range(rng.randrange(0, 160)))


def make_params(seed):
    rng = random.Random(seed + 10000)
    keys = ["a", "x", "$ne", "constructor", "user.name", "a[b]", "a[]"]
    output = {}
    for _ in range(rng.randrange(1, 8)):
        key = rng.choice(keys)
        output[key] = rng.choice(["1", "", ["1", "2"], {"x": "1"}, 3, None])
    return output


def codes(result):
    return {finding.code for finding in result.findings}


class TestFuzz(unittest.TestCase):
    def assert_canonical_roundtrip(self, result):
        reparsed = audit_query(result.canonical_query, policy=result.policy)
        self.assertTrue(reparsed.ok, reparsed.to_dict())
        self.assertEqual(reparsed.params, result.params)
        self.assertEqual(reparsed.canonical_query, result.canonical_query)

    def assert_boundary_invariants(self, result):
        self.assertIsInstance(result.ok, bool)
        self.assertLessEqual(len(result.findings), result.policy.max_findings)
        self.assertGreaterEqual(result.stats.byte_length, 0)
        self.assertGreaterEqual(result.stats.param_count, 0)
        self.assertGreaterEqual(result.stats.entry_count, 0)
        self.assertGreaterEqual(result.stats.max_depth_observed, 0)
        if result.stats.truncated_findings:
            self.assertFalse(result.ok, "finding truncation must fail closed")
        if result.ok:
            self.assert_canonical_roundtrip(result)

    def test_dangerous_keys_fail_closed_and_sanitize_removes_their_root(self):
        cases = (
            ("$ne=1&page=1", "$ne", "PYQUERYCAGE_NOSQL_OPERATOR"),
            ("x%5B%24ne%5D=1&page=1", "x", "PYQUERYCAGE_NOSQL_OPERATOR"),
            ("constructor=1&page=1", "constructor", "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
            ("__proto__=1&page=1", "__proto__", "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
            ("user.name=1&page=1", "user.name", "PYQUERYCAGE_DOT_PATH_TRAVERSAL"),
            ("password=1&page=1", "password", "PYQUERYCAGE_SECRET_IN_QUERY"),
        )
        for query, root, expected_code in cases:
            with self.subTest(query=query):
                result = audit_query(query, policy=_POLICY)
                self.assertFalse(result.ok, result.to_dict())
                self.assertIn(expected_code, codes(result))
                cleaned = sanitize_query(query, policy=_POLICY)
                self.assertTrue(cleaned.ok, cleaned.to_dict())
                self.assertEqual(cleaned.canonical_query, "page=1")
                self.assertIn(root, cleaned.removed_params)
                self.assertNotIn(root, cleaned.params)

    def test_duplicate_collision_and_case_variants_fail_closed(self):
        cases = (
            ("a=1&a=2", "PYQUERYCAGE_DUPLICATE_PARAMETER"),
            ("%61=1&a=2", "PYQUERYCAGE_KEY_COLLISION"),
            ("a%5Bb%5D=1&a[b]=2", "PYQUERYCAGE_KEY_COLLISION"),
            ("A=1&a=2", "PYQUERYCAGE_CASE_COLLISION"),
        )
        for query, expected_code in cases:
            with self.subTest(query=query):
                result = audit_query(query, policy=_POLICY)
                self.assertFalse(result.ok, result.to_dict())
                self.assertIn(expected_code, codes(result))

    def test_hostile_encoding_and_delimiter_mutations_fail_closed(self):
        cases = (
            ("%zz=1", "PYQUERYCAGE_INVALID_ENCODING"),
            ("a=%ff", "PYQUERYCAGE_INVALID_ENCODING"),
            ("a=%2524ne", "PYQUERYCAGE_DOUBLE_ENCODING"),
            ("a=1;2=3", "PYQUERYCAGE_SEMICOLON_DELIMITER"),
            ("a=1#x", "PYQUERYCAGE_FRAGMENT_SMUGGLING"),
            ("a[100]=1", "PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE"),
            ("a[01]=1", "PYQUERYCAGE_SPARSE_ARRAY"),
        )
        for query, expected_code in cases:
            with self.subTest(query=query):
                result = audit_query(query, policy=_POLICY)
                self.assertFalse(result.ok, result.to_dict())
                self.assertIn(expected_code, codes(result))

    def test_canonical_key_order_is_insertion_independent(self):
        left = {"z": "1", "a": "2", "m": {"b": "3", "a": "4"}}
        right = {"m": {"a": "4", "b": "3"}, "a": "2", "z": "1"}
        first = audit_params(left, policy=_POLICY)
        second = audit_params(right, policy=_POLICY)
        self.assertTrue(first.ok, first.to_dict())
        self.assertTrue(second.ok, second.to_dict())
        self.assertEqual(first.canonical_query, second.canonical_query)
        self.assertEqual(first.params, second.params)
        self.assert_canonical_roundtrip(first)

    def test_mapping_scalars_have_canonical_string_semantics(self):
        result = audit_params({"true": True, "false": False, "none": None, "int": 3, "float": 1.5}, policy=_POLICY)
        self.assertTrue(result.ok, result.to_dict())
        self.assertEqual(result.params["true"], "true")
        self.assertEqual(result.params["false"], "false")
        self.assertEqual(result.params["none"], "")
        self.assertEqual(result.params["int"], "3")
        self.assertEqual(result.params["float"], "1.5")
        self.assertEqual(result.canonical_query, "false=false&float=1.5&int=3&none=&true=true")
        self.assert_canonical_roundtrip(result)

    def test_array_order_is_preserved_as_semantic_input(self):
        ascending = audit_params({"a": ["1", "2"]}, policy=_POLICY)
        descending = audit_params({"a": ["2", "1"]}, policy=_POLICY)
        self.assertTrue(ascending.ok, ascending.to_dict())
        self.assertTrue(descending.ok, descending.to_dict())
        self.assertNotEqual(ascending.canonical_query, descending.canonical_query)
        self.assertEqual(ascending.params["a"], ("1", "2"))
        self.assertEqual(descending.params["a"], ("2", "1"))
        self.assert_canonical_roundtrip(ascending)
        self.assert_canonical_roundtrip(descending)

    def test_cyclic_mapping_fails_closed_without_raising(self):
        hostile = {"page": "1"}
        hostile["self"] = hostile
        result = audit_params(hostile, policy=_POLICY)
        self.assertFalse(result.ok, result.to_dict())
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", codes(result))


def query_case(seed):
    def test(self):
        query = make_query(seed)
        try:
            result = audit_query(query, policy=_POLICY)
        except Exception as error:
            self.fail("audit_query raised for generated input %r: %r" % (query, error))
        self.assert_boundary_invariants(result)
    return test


def params_case(seed):
    def test(self):
        params = make_params(seed)
        try:
            result = audit_params(params, policy=_POLICY)
        except Exception as error:
            self.fail("audit_params raised for generated input %r: %r" % (params, error))
        self.assert_boundary_invariants(result)
    return test


for seed in range(70):
    setattr(TestFuzz, "test_query_fuzz_%03d" % seed, query_case(seed))
for seed in range(30):
    setattr(TestFuzz, "test_params_fuzz_%03d" % seed, params_case(seed))

if __name__ == "__main__":
    unittest.main()
