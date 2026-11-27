"""Regression tests for adversarial red-team audit findings."""
from __future__ import annotations

import tracemalloc
import unittest
from collections.abc import Mapping

from pyquerycage import QuerySerializationError, REST_API_POLICY, audit_params, audit_query, neutralize_terminal, sanitize_query, serialize_query

from helpers import finding_codes


class TestStructuralSecurityRegression(unittest.TestCase):
    def test_arrays_of_objects_do_not_mask_nosql(self):
        result = audit_query("q[$or][0][admin]=true", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_MALFORMED_KEY", finding_codes(result))
        self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", finding_codes(result))

    def test_unbalanced_key_does_not_mask_nosql(self):
        result = audit_query("$or[=true", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_MALFORMED_KEY", finding_codes(result))
        self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", finding_codes(result))

    def test_mapping_array_object_does_not_mask_nosql(self):
        result = audit_params({"q": {"$or": [{"admin": "true"}]}}, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", finding_codes(result))
        self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", finding_codes(result))

    def test_nested_mapping_inside_rejected_array_does_not_mask_nosql(self):
        result = audit_params({"q": {"filter": [{"$ne": "1"}]}}, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", finding_codes(result))
        self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", finding_codes(result))

    def test_deep_nesting_fails_without_recursion_error(self):
        key = "a" + "[b]" * 1000 + "=1"
        policy = REST_API_POLICY.replace(max_key_length=4096)
        result = audit_query(key, policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_NESTING_TOO_DEEP", finding_codes(result))


class TestBoundedInputRegression(unittest.TestCase):
    def test_oversized_bytes_rejected_before_decode_allocation(self):
        payload = ("a=1&" * 150000).encode("ascii")
        policy = REST_API_POLICY.replace(max_bytes=100, max_key_length=8, max_value_length=8)
        tracemalloc.start()
        try:
            result = audit_query(payload, policy=policy)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_QUERY_TOO_LARGE", finding_codes(result))
        self.assertLess(peak, 150000)

    def test_wide_query_rejected_without_full_piece_list(self):
        query = "&".join("k" + str(index) + "=v" for index in range(70000))
        policy = REST_API_POLICY.replace(max_bytes=1000000, max_params=64)
        tracemalloc.start()
        try:
            result = audit_query(query, policy=policy)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_TOO_MANY_PARAMS", finding_codes(result))
        self.assertLessEqual(result.stats.entry_count, 64)
        self.assertLess(peak, 500000)

    def test_oversized_str_subclass_value_is_not_copied(self):
        class LargeValue(str):
            pass

        policy = REST_API_POLICY.replace(max_value_length=100)
        value = LargeValue("x" * 500000)
        tracemalloc.start()
        try:
            result = audit_params({"x": value}, policy=policy)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_VALUE_TOO_LONG", finding_codes(result))
        self.assertLess(peak, 250000)

    def test_infinite_invalid_pair_generator_is_bounded(self):
        count = [0]

        def pairs():
            while True:
                count[0] += 1
                yield ("x", object())

        result = audit_params(pairs(), policy="rest-api")
        self.assertFalse(result.ok)
        self.assertEqual(count[0], 65)
        self.assertIn("PYQUERYCAGE_TOO_MANY_PARAMS", finding_codes(result))

    def test_infinite_empty_mapping_keys_are_bounded(self):
        class InfiniteEmpty(dict):
            def __init__(self):
                super().__init__()
                self.count = 0

            def items(self):
                while True:
                    self.count += 1
                    yield "x", {}

        policy = REST_API_POLICY.replace(max_params=4, max_depth=0, max_array_index=0, max_array_length=1)
        hostile = InfiniteEmpty()
        result = audit_params(hostile, policy=policy)
        self.assertFalse(result.ok)
        self.assertLessEqual(hostile.count, 9)
        self.assertIn("PYQUERYCAGE_TOO_MANY_PARAMS", finding_codes(result))

    def test_shared_mapping_dag_fails_closed(self):
        leaf = {}
        dag = leaf
        for _ in range(8):
            dag = {"left": dag, "right": dag}
        result = audit_params(dag, policy=REST_API_POLICY.replace(max_depth=32))
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", finding_codes(result))

    def test_cyclic_list_input_does_not_recurse(self):
        values = []
        values.append(values)
        result = audit_params({"x": values}, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", finding_codes(result))


class HostileMapping(Mapping):
    def __iter__(self):
        yield "safe"

    def __len__(self):
        return 1

    def __getitem__(self, key):
        raise RuntimeError("hostile getitem")


class EvilItemsDict(dict):
    def items(self):
        raise RuntimeError("hostile items")


class EvilListLen(list):
    def __len__(self):
        raise RuntimeError("hostile len")


class EvilListIter(list):
    def __iter__(self):
        raise RuntimeError("hostile iter")


class HostileFramework:
    @property
    def lists(self):
        raise RuntimeError("hostile lists")


class HostileScope(dict):
    def get(self, key, default=None):
        raise RuntimeError("hostile get")


class EvilKey(str):
    def find(self, *args):
        raise RuntimeError("hostile find")


class EvilQuery(str):
    def startswith(self, *args):
        raise RuntimeError("hostile startswith")


class EvilBytes(bytes):
    def decode(self, *args, **kwargs):
        return "safe=1"

    def __len__(self):
        raise RuntimeError("hostile len")


class TestHostileObjectRegression(unittest.TestCase):
    def assert_invalid_input(self, value):
        result = audit_params(value, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", finding_codes(result))

    def test_hostile_mapping_getitem(self):
        self.assert_invalid_input(HostileMapping())

    def test_hostile_mapping_items(self):
        self.assert_invalid_input(EvilItemsDict({"safe": "1"}))

    def test_hostile_array_len(self):
        self.assert_invalid_input({"x": EvilListLen(["1"])})

    def test_hostile_array_iter(self):
        self.assert_invalid_input({"x": EvilListIter(["1"])})

    def test_hostile_framework_property(self):
        self.assert_invalid_input(HostileFramework())

    def test_hostile_scope_get(self):
        self.assert_invalid_input(HostileScope({"type": "http", "query_string": b"a=1"}))

    def test_infinite_wsgi_key_view_is_bounded(self):
        class InfiniteKeys(dict):
            def keys(self):
                while True:
                    yield "x"

        result = audit_params(InfiniteKeys({"QUERY_STRING": "a=1"}), policy="rest-api")
        self.assertIsInstance(result.ok, bool)

    def test_hostile_str_subclass_key_is_normalized(self):
        result = audit_params({EvilKey("a"): "1"}, policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], "1")

    def test_hostile_str_subclass_query_is_normalized(self):
        result = audit_query(EvilQuery("a=1"), policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], "1")

    def test_hostile_bytes_methods_are_not_trusted(self):
        result = audit_query(EvilBytes(b"a=1"), policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], "1")

    def test_serializer_raises_typed_error_for_hostile_mapping(self):
        with self.assertRaises(QuerySerializationError):
            serialize_query(HostileMapping(), policy="rest-api")

    def test_neutralize_terminal_normalizes_hostile_str_subclass(self):
        class HostileDisplay(str):
            def __iter__(self):
                raise RuntimeError("hostile iter")

        self.assertEqual(neutralize_terminal(HostileDisplay("safe")), "safe")


class TestSanitizerRegression(unittest.TestCase):
    def test_case_collision_removes_every_variant(self):
        result = sanitize_query("role=1&ROLE=2&page=1", policy="rest-api")
        self.assertNotIn("role", result.params)
        self.assertNotIn("ROLE", result.params)
        self.assertEqual(result.canonical_query, "page=1")
        self.assertEqual(set(result.removed_params), {"role", "ROLE"})

    def test_invalid_encoded_alias_implicates_decoded_key(self):
        result = sanitize_query("a=1&%61=%zz&page=1", policy="rest-api")
        self.assertNotIn("a", result.params)
        self.assertEqual(result.canonical_query, "page=1")
        self.assertIn("a", result.removed_params)

    def test_global_sanitizer_failure_does_not_call_hostile_bool(self):
        class HostileBytes(bytes):
            def __bool__(self):
                raise RuntimeError("hostile bool")

        class HostileString(str):
            def __bool__(self):
                raise RuntimeError("hostile bool")

        oversized = "a=1&" * 3000
        for value in (HostileBytes(oversized.encode("ascii")), HostileString(oversized)):
            result = sanitize_query(value, policy="rest-api")
            self.assertEqual(result.canonical_query, "")
            self.assertTrue(result.changed)


if __name__ == "__main__":
    unittest.main()
