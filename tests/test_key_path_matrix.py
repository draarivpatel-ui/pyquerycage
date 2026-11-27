"""Generated dangerous key, bracket path, dot path, and array syntax tests."""
from __future__ import annotations

import unittest

from pyquerycage import REST_API_POLICY, audit_query

from helpers import finding_codes


def _expect_code(query, expected, policy="rest-api"):
    def test(self):
        result = audit_query(query, policy=policy)
        self.assertFalse(result.ok, query)
        self.assertIn(expected, finding_codes(result), repr([f.to_dict() for f in result.findings]))
    return test


class TestKeyPathMatrix(unittest.TestCase):
    def test_plain_nested_bracket(self):
        result = audit_query("user[name]=ada", policy="rest-api")
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.params["user"]["name"], "ada")

    def test_two_level_nested_bracket(self):
        result = audit_query("a[b][c]=1", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"]["b"]["c"], "1")

    def test_strict_policy_rejects_brackets(self):
        result = audit_query("a[b]=1", policy="strict")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_NESTING_NOT_ALLOWED", finding_codes(result))

    def test_append_array(self):
        result = audit_query("a[]=1&a[]=2", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], ("1", "2"))

    def test_explicit_contiguous_array(self):
        result = audit_query("a[0]=x&a[1]=y", policy="rest-api")
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.params["a"], ("x", "y"))

    def test_explicit_zero_array(self):
        result = audit_query("a[0]=x", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], ("x",))

    def test_nested_object_array(self):
        result = audit_query("a[b][]=x&a[b][]=y", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"]["b"], ("x", "y"))

    def test_strict_rejects_array(self):
        result = audit_query("a[]=1", policy="strict")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_NESTING_NOT_ALLOWED", finding_codes(result))


_NOSQL = [
    "$ne",
    "$gt",
    "$gte",
    "$lt",
    "$lte",
    "$in",
    "$nin",
    "$regex",
    "$where",
    "$expr",
    "$function",
    "$accumulator",
    "$or",
    "$and",
    "$nor",
    "$not",
    "$exists",
    "$type",
    "$elemMatch",
    "$lookup",
    "$merge",
    "$out",
    "$set",
    "$unset",
    "$inc",
    "$push",
    "$pull",
    "$all",
    "$size",
    "$slice",
    "$text",
    "$search",
    "$geoNear",
    "$natural",
]

for _index, _operator in enumerate(_NOSQL):
    setattr(TestKeyPathMatrix, "test_nosql_plain_%02d" % _index, _expect_code(_operator + "=1", "PYQUERYCAGE_NOSQL_OPERATOR"))

_ENCODED_NOSQL = [
    "%24ne=1",
    "%24gt=1",
    "%24where=1",
    "a[%24ne]=1",
    "a[%24where]=1",
    "%2524ne=1",
    "a[%2524ne]=1",
    "%24Ne=1",
    "%24REGEX=1",
    "x[%24or][y]=1",
]

for _index, _query in enumerate(_ENCODED_NOSQL):
    setattr(TestKeyPathMatrix, "test_nosql_encoded_%02d" % _index, _expect_code(_query, "PYQUERYCAGE_NOSQL_OPERATOR"))

_PYTHON_KEYS = [
    "__class__",
    "__globals__",
    "__builtins__",
    "__subclasses__",
    "__init__",
    "__dict__",
    "__mro__",
    "__bases__",
    "__getattribute__",
    "_private",
    "_csrf",
    "__module__",
]

_JS_KEYS = [
    "__proto__",
    "constructor",
    "prototype",
    "toString",
    "valueOf",
    "hasOwnProperty",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toLocaleString",
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
]

for _index, _key in enumerate(_PYTHON_KEYS):
    setattr(TestKeyPathMatrix, "test_python_attr_plain_%02d" % _index, _expect_code(_key + "=1", "PYQUERYCAGE_ATTRIBUTE_POLLUTION"))
    setattr(TestKeyPathMatrix, "test_python_attr_bracket_%02d" % _index, _expect_code("x[" + _key + "]=1", "PYQUERYCAGE_ATTRIBUTE_POLLUTION"))

for _index, _key in enumerate(_JS_KEYS):
    setattr(TestKeyPathMatrix, "test_js_proto_plain_%02d" % _index, _expect_code(_key + "=1", "PYQUERYCAGE_PROTOTYPE_POLLUTION"))
    setattr(TestKeyPathMatrix, "test_js_proto_bracket_%02d" % _index, _expect_code("x[" + _key + "]=1", "PYQUERYCAGE_PROTOTYPE_POLLUTION"))

_DOT_POLLUTION = [
    ("obj.constructor=1", "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
    ("obj.prototype=1", "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
    ("obj.__class__=1", "PYQUERYCAGE_ATTRIBUTE_POLLUTION"),
    ("obj.$ne=1", "PYQUERYCAGE_NOSQL_OPERATOR"),
    ("x.constructor.prototype=1", "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
]

for _index, (_query, _code) in enumerate(_DOT_POLLUTION):
    setattr(TestKeyPathMatrix, "test_dot_path_pollution_%02d" % _index, _expect_code(_query, _code))

_MALFORMED = [
    ("[a]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a]b[x]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[b=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[b]]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[[b]]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[b][c=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[]x=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[0][b]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[][b]=1", "PYQUERYCAGE_MALFORMED_KEY"),
    ("a[00]=1", "PYQUERYCAGE_SPARSE_ARRAY"),
    ("a[01]=1", "PYQUERYCAGE_SPARSE_ARRAY"),
    ("a[-1]=1", "PYQUERYCAGE_SPARSE_ARRAY"),
    ("a[99999999]=1", "PYQUERYCAGE_ARRAY_INDEX_TOO_LARGE"),
    ("a[1]=x", "PYQUERYCAGE_SPARSE_ARRAY"),
    ("a[2]=x", "PYQUERYCAGE_SPARSE_ARRAY"),
    ("a[99]=x", "PYQUERYCAGE_SPARSE_ARRAY"),
    ("a[b][c][d]=1", "PYQUERYCAGE_NESTING_TOO_DEEP"),
]

for _index, (_query, _code) in enumerate(_MALFORMED):
    setattr(TestKeyPathMatrix, "test_malformed_path_%02d" % _index, _expect_code(_query, _code))

_DOT_KEYS = [
    "user.password=1",
    ".user=1",
    "user.=1",
    "user..password=1",
    "a.b.c=1",
    ".=1",
    "..=1",
    "a[.]=1",
    "a[x.]=1",
    "a[.x]=1",
]

for _index, _query in enumerate(_DOT_KEYS):
    setattr(TestKeyPathMatrix, "test_dot_path_blocked_%02d" % _index, _expect_code(_query, "PYQUERYCAGE_DOT_PATH_TRAVERSAL"))


def _dot_literal_opt_in(self):
    policy = REST_API_POLICY.replace(block_mongo_dot_paths=False)
    result = audit_query("user.name=ada", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
    self.assertEqual(result.params["user.name"], "ada")


def _dot_notation_opt_in(self):
    policy = REST_API_POLICY.replace(block_mongo_dot_paths=False, allow_dot_notation=True)
    result = audit_query("user.name=ada", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
    self.assertEqual(result.params["user"]["name"], "ada")


def _dot_notation_empty_rejected(self):
    policy = REST_API_POLICY.replace(block_mongo_dot_paths=False, allow_dot_notation=True)
    result = audit_query("user..name=ada", policy=policy)
    self.assertFalse(result.ok)
    self.assertIn("PYQUERYCAGE_MALFORMED_KEY", finding_codes(result))


def _dot_notation_still_blocked_by_default(self):
    policy = REST_API_POLICY.replace(allow_dot_notation=True)
    result = audit_query("user.name=ada", policy=policy)
    self.assertFalse(result.ok)
    self.assertIn("PYQUERYCAGE_DOT_PATH_TRAVERSAL", finding_codes(result))


TestKeyPathMatrix.test_dot_literal_opt_in = _dot_literal_opt_in
TestKeyPathMatrix.test_dot_notation_opt_in = _dot_notation_opt_in
TestKeyPathMatrix.test_dot_notation_empty_rejected = _dot_notation_empty_rejected
TestKeyPathMatrix.test_dot_notation_still_blocked_by_default = _dot_notation_still_blocked_by_default

if __name__ == "__main__":
    unittest.main()
