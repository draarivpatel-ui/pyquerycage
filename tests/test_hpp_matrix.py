"""Generated HTTP Parameter Pollution and array shape matrix tests."""
from __future__ import annotations

import unittest

from pyquerycage import REST_API_POLICY, audit_query

from helpers import finding_codes


def _rest(**overrides):
    return REST_API_POLICY.replace(**overrides)


def _duplicate_case(query, index):
    def test(self):
        result = audit_query(query, policy="rest-api")
        self.assertFalse(result.ok, query)
        self.assertIn("PYQUERYCAGE_DUPLICATE_PARAMETER", finding_codes(result))
    return test


class TestHppMatrix(unittest.TestCase):
    def test_unique_keys_pass(self):
        result = audit_query("a=1&b=2&c=3", policy="rest-api")
        self.assertTrue(result.ok)

    def test_duplicate_first_policy(self):
        result = audit_query("a=1&a=2", policy=_rest(duplicate_policy="first"))
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], "1")
        self.assertEqual(result.warning_count, 1)

    def test_duplicate_last_policy(self):
        result = audit_query("a=1&a=2", policy=_rest(duplicate_policy="last"))
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], "2")
        self.assertEqual(result.warning_count, 1)

    def test_duplicate_allow_list(self):
        policy = _rest(duplicate_policy="allow_list", duplicate_allowlist=("tag",))
        result = audit_query("tag=one&tag=two", policy=policy)
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.params["tag"], ("one", "two"))

    def test_duplicate_allow_list_other_root_rejected(self):
        policy = _rest(duplicate_policy="allow_list", duplicate_allowlist=("tag",))
        result = audit_query("id=one&id=two", policy=policy)
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_DUPLICATE_PARAMETER", finding_codes(result))

    def test_duplicate_allow_list_empty_allowlist_rejects(self):
        policy = _rest(duplicate_policy="allow_list")
        result = audit_query("tag=one&tag=two", policy=policy)
        self.assertFalse(result.ok)

    def test_duplicate_stats_count(self):
        result = audit_query("a=1&a=2&a=3", policy="rest-api")
        self.assertEqual(result.stats.duplicate_count, 2)

    def test_key_collision_encoded_key(self):
        result = audit_query("role=1&%72ole=2", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_KEY_COLLISION", finding_codes(result))

    def test_key_collision_nested_encoded_bracket(self):
        result = audit_query("a[b]=1&a%5Bb%5D=2", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_KEY_COLLISION", finding_codes(result))

    def test_key_collision_can_be_warning_when_disabled(self):
        policy = _rest(reject_key_collisions=False, duplicate_policy="first")
        result = audit_query("role=1&%72ole=2", policy=policy)
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.params["role"], "1")
        self.assertGreaterEqual(result.warning_count, 1)

    def test_case_collision_disabled_is_warning(self):
        policy = _rest(reject_case_collisions=False)
        result = audit_query("role=1&ROLE=2", policy=policy)
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertGreaterEqual(result.warning_count, 1)

    def test_case_collision_unicode_casefold(self):
        result = audit_query("Straße=1&STRASSE=2", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_CASE_COLLISION", finding_codes(result))


_DUPLICATE_QUERIES = [
    "a=1&a=2",
    "a=1&a=1",
    "x=&x=",
    "page=1&page=2",
    "id=a&id=b&id=c",
    "a[b]=1&a[b]=2",
    "a=1&%61=2",
    "%61=1&a=2",
    "q=one&q=two&q=three",
    "a=1&a=2&b=3",
]

for _index, _query in enumerate(_DUPLICATE_QUERIES):
    setattr(TestHppMatrix, "test_duplicate_reject_%02d" % _index, _duplicate_case(_query, _index))

_FIRST_LAST = [
    ("a=1&a=2", "a", "1", "2"),
    ("x=one&x=two&x=three", "x", "one", "three"),
    ("page=1&page=9", "page", "1", "9"),
    ("q=&q=x", "q", "", "x"),
]

for _index, (_query, _key, _first, _last) in enumerate(_FIRST_LAST):
    def make_first(query=_query, key=_key, expected=_first):
        def test(self):
            result = audit_query(query, policy=_rest(duplicate_policy="first"))
            self.assertTrue(result.ok)
            self.assertEqual(result.params[key], expected)
        return test

    def make_last(query=_query, key=_key, expected=_last):
        def test(self):
            result = audit_query(query, policy=_rest(duplicate_policy="last"))
            self.assertTrue(result.ok)
            self.assertEqual(result.params[key], expected)
        return test

    setattr(TestHppMatrix, "test_duplicate_first_matrix_%02d" % _index, make_first())
    setattr(TestHppMatrix, "test_duplicate_last_matrix_%02d" % _index, make_last())

_CASE_COLLISIONS = [
    "role=1&ROLE=2",
    "Role=1&role=2",
    "id=1&ID=2",
    "Page=1&page=2",
    "q=1&Q=2",
    "a=1&A=2",
    "user=1&User=2",
    "sort=1&SORT=2",
]

for _index, _query in enumerate(_CASE_COLLISIONS):
    setattr(TestHppMatrix, "test_case_collision_%02d" % _index, _duplicate_case.__wrapped__ if False else (lambda query=_query: (lambda self: self.assertIn("PYQUERYCAGE_CASE_COLLISION", finding_codes(audit_query(query, policy="rest-api")))))())

_SHAPE_CONFUSION = [
    "id=1&id[]=2",
    "id[]=2&id=1",
    "id=1&id[0]=2",
    "id[0]=2&id=1",
    "user=1&user[name]=x",
    "user[name]=x&user=1",
    "a=1&a[b]=2",
    "a[b]=2&a=1",
    "a=1&a[]=2&a[]=3",
    "a[0]=1&a=2",
]

for _index, _query in enumerate(_SHAPE_CONFUSION):
    def make_shape(query=_query):
        def test(self):
            result = audit_query(query, policy="rest-api")
            self.assertFalse(result.ok, query)
            self.assertIn("PYQUERYCAGE_SHAPE_CONFLICT", finding_codes(result))
        return test
    setattr(TestHppMatrix, "test_shape_confusion_%02d" % _index, make_shape())

_ARRAY_CASES = [
    ("a[]=1&a[0]=2", "PYQUERYCAGE_SHAPE_CONFLICT"),
    ("a[0]=2&a[]=1", "PYQUERYCAGE_SHAPE_CONFLICT"),
    ("a[0]=1&a[0]=2", "PYQUERYCAGE_DUPLICATE_PARAMETER"),
    ("a[1]=1&a[1]=2", "PYQUERYCAGE_DUPLICATE_PARAMETER"),
]

for _index, (_query, _code) in enumerate(_ARRAY_CASES):
    setattr(TestHppMatrix, "test_array_ambiguity_%02d" % _index, _expect := (lambda query=_query, code=_code: (lambda self: self.assertIn(code, finding_codes(audit_query(query, policy="rest-api")))))())


def _array_allowlist_pass(self):
    policy = _rest(array_param_allowlist=("tag",))
    result = audit_query("tag[]=a&tag[]=b", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))


def _array_allowlist_rejects_other(self):
    policy = _rest(array_param_allowlist=("tag",))
    result = audit_query("id[]=1", policy=policy)
    self.assertFalse(result.ok)
    self.assertIn("PYQUERYCAGE_ARRAY_NOT_ALLOWED", finding_codes(result))


def _arrays_disabled(self):
    policy = _rest(allow_arrays=False)
    result = audit_query("tag[]=1", policy=policy)
    self.assertFalse(result.ok)
    self.assertIn("PYQUERYCAGE_ARRAY_NOT_ALLOWED", finding_codes(result))


def _array_length_bound(self):
    policy = _rest(max_array_index=1, max_array_length=2)
    result = audit_query("a[]=1&a[]=2&a[]=3", policy=policy)
    self.assertFalse(result.ok)
    self.assertIn("PYQUERYCAGE_SPARSE_ARRAY", finding_codes(result))


def _array_length_boundary_pass(self):
    policy = _rest(max_array_index=1, max_array_length=2)
    result = audit_query("a[]=1&a[]=2", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))


def _append_many_bounded(self):
    policy = _rest(max_array_index=19, max_array_length=20)
    query = "&".join("a[]=" + str(index) for index in range(20))
    result = audit_query(query, policy=policy)
    self.assertTrue(result.ok)
    self.assertEqual(len(result.params["a"]), 20)


TestHppMatrix.test_array_allowlist_pass = _array_allowlist_pass
TestHppMatrix.test_array_allowlist_rejects_other = _array_allowlist_rejects_other
TestHppMatrix.test_arrays_disabled = _arrays_disabled
TestHppMatrix.test_array_length_bound = _array_length_bound
TestHppMatrix.test_array_length_boundary_pass = _array_length_boundary_pass
TestHppMatrix.test_append_many_bounded = _append_many_bounded

if __name__ == "__main__":
    unittest.main()
