"""Canonical serializer, sanitizer, and round-trip tests."""
from __future__ import annotations

import unittest

from pyquerycage import REST_API_POLICY, QuerySerializationError, audit_query, parse_query, sanitize_query, serialize_query


def ser(params, policy="rest-api"):
    return serialize_query(params, policy=policy)


def expect_exact(params, expected, policy="rest-api"):
    def test(self):
        self.assertEqual(ser(params, policy), expected)
    return test


def expect_sanitize(query, expected, removed=(), policy="rest-api"):
    def test(self):
        result = sanitize_query(query, policy=policy)
        self.assertTrue(result.ok, repr([x.to_dict() for x in result.findings]))
        self.assertEqual(result.canonical_query, expected)
        self.assertEqual(tuple(removed), result.removed_params)
    return test


class TestSerializerSanitize(unittest.TestCase):
    def test_spaces_use_percent20(self):
        self.assertEqual(ser({"q": "hello world"}), "q=hello%20world")

    def test_plus_is_encoded(self):
        self.assertEqual(ser({"q": "a+b"}), "q=a%2Bb")

    def test_unicode_is_utf8_encoded(self):
        self.assertEqual(ser({"q": "\u20ac"}), "q=%E2%82%AC")

    def test_key_order_deterministic(self):
        self.assertEqual(ser({"b": "2", "a": "1"}), "a=1&b=2")

    def test_roundtrip_flat(self):
        output = ser({"q": "hello world", "page": "2"})
        self.assertEqual(parse_query(output, policy="rest-api")["q"], "hello world")

    def test_roundtrip_nested(self):
        output = ser({"user": {"name": "ada"}, "tag": ["x", "y"]})
        parsed = parse_query(output, policy="rest-api")
        self.assertEqual(parsed["user"]["name"], "ada")
        self.assertEqual(parsed["tag"], ("x", "y"))

    def test_dangerous_key_raises(self):
        with self.assertRaises(QuerySerializationError):
            ser({"$ne": "1"})

    def test_invalid_scalar_raises(self):
        with self.assertRaises(QuerySerializationError):
            ser({"x": object()})

    def test_nonfinite_float_raises(self):
        with self.assertRaises(QuerySerializationError):
            ser({"x": float("nan")})

    def test_semicolon_can_serialize_when_explicitly_allowed(self):
        policy = REST_API_POLICY.replace(reject_semicolons=False)
        self.assertEqual(ser({"a": ";"}, policy), "a=%3B")

    def test_safe_sanitize_unchanged(self):
        result = sanitize_query("a=1&b=2", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertFalse(result.changed)
        self.assertEqual(result.canonical_query, "a=1&b=2")

    def test_sanitize_too_many_params_empty(self):
        policy = REST_API_POLICY.replace(max_params=1)
        result = sanitize_query("a=1&b=2", policy=policy)
        self.assertEqual(result.canonical_query, "")

    def test_sanitize_schema_missing_required_not_ok(self):
        result = sanitize_query("a=1", policy="rest-api", schema={"id": {"type": "int", "required": True}})
        self.assertFalse(result.ok)

    def test_sanitize_mapping_input(self):
        result = sanitize_query({"a": "1", "$ne": "2"}, policy="rest-api")
        self.assertEqual(result.canonical_query, "a=1")
        self.assertIn("$ne", result.removed_params)


_EXACT = [
    ({"a": ""}, "a="),
    ({"a": None}, "a="),
    ({"a": True}, "a=true"),
    ({"a": False}, "a=false"),
    ({"a": 3}, "a=3"),
    ({"a": -2}, "a=-2"),
    ({"a": 1.5}, "a=1.5"),
    ({"a": "!"}, "a=%21"),
    ({"a": "'"}, "a=%27"),
    ({"a": "("}, "a=%28"),
    ({"a": ")"}, "a=%29"),
    ({"a": "*"}, "a=%2A"),
    ({"a": "/"}, "a=%2F"),
    ({"a": "?"}, "a=%3F"),
    ({"a": "#"}, "a=%23"),
    ({"a": "&"}, "a=%26"),
    ({"a": "="}, "a=%3D"),
    ({"a": "%"}, "a=%25"),
    ({"a": "["}, "a=%5B"),
    ({"a": "]"}, "a=%5D"),
    ({"user": {"name": "x"}}, "user%5Bname%5D=x"),
    ({"a": ["x", "y"]}, "a%5B%5D=x&a%5B%5D=y"),
    ({"z": "1", "A": "2", "m": "3"}, "A=2&m=3&z=1"),
]
for i, (params, expected) in enumerate(_EXACT):
    setattr(TestSerializerSanitize, "test_serialize_exact_%02d" % i, expect_exact(params, expected))

_SANITIZE = [
    ("a=1&%24ne=2", "a=1", ("$ne",)),
    ("a=1&constructor=2", "a=1", ("constructor",)),
    ("a=1&__class__=2", "a=1", ("__class__",)),
    ("a=1&user.name=2", "a=1", ("user.name",)),
    ("a=1&a=2", "", ("a",)),
    ("a=1&id=2&id[]=3", "a=1", ("id",)),
    ("bad=%zz&a=1", "a=1", ("bad",)),
    ("a[%24ne]=1&b=2", "b=2", ("a",)),
]
for i, (query, expected, removed) in enumerate(_SANITIZE):
    setattr(TestSerializerSanitize, "test_sanitize_matrix_%02d" % i, expect_sanitize(query, expected, removed))

if __name__ == "__main__":
    unittest.main()
