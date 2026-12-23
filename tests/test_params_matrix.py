"""Generated audit_params mapping, framework, WSGI, and ASGI tests."""
from __future__ import annotations

import unittest

from pyquerycage import audit_params

from helpers import finding_codes


class Multi:
    def __init__(self, values): self.values = values
    def lists(self): return iter(self.values)


class MultiItems:
    def __init__(self, values): self.values = values
    def multi_items(self): return iter(self.values)


def blocked(params, code):
    def test(self):
        result = audit_params(params, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn(code, finding_codes(result), repr([x.to_dict() for x in result.findings]))
    return test


def accepted(params, key, expected):
    def test(self):
        result = audit_params(params, policy="rest-api")
        self.assertTrue(result.ok, repr([x.to_dict() for x in result.findings]))
        self.assertEqual(result.params[key], expected)
    return test


class TestParamsMatrix(unittest.TestCase):
    def test_nested_mapping(self):
        r = audit_params({"user": {"name": "ada"}}, policy="rest-api")
        self.assertTrue(r.ok)
        self.assertEqual(r.params["user"]["name"], "ada")

    def test_array_mapping(self):
        r = audit_params({"tag": ["a", "b"]}, policy="rest-api")
        self.assertTrue(r.ok)
        self.assertEqual(r.params["tag"], ("a", "b"))

    def test_wsgi(self):
        r = audit_params({"QUERY_STRING": "a=1", "wsgi.version": (1, 0)}, policy="rest-api")
        self.assertTrue(r.ok)
        self.assertEqual(r.params["a"], "1")

    def test_wsgi_raw_utf8_bytes_use_pep3333_latin1_transport(self):
        r = audit_params({"QUERY_STRING": "q=caf\u00c3\u00a9", "wsgi.version": (1, 0)}, policy="rest-api")
        self.assertTrue(r.ok)
        self.assertEqual(r.params["q"], "caf\u00e9")

    def test_wsgi_raw_format_character_rejected(self):
        r = audit_params({"QUERY_STRING": "q=\u00ef\u00bb\u00bfx", "wsgi.version": (1, 0)}, policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER", [f.code for f in r.findings])

    def test_wsgi_raw_invalid_utf8_rejected(self):
        r = audit_params({"QUERY_STRING": "q=\u00ff", "wsgi.version": (1, 0)}, policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_INVALID_ENCODING", [f.code for f in r.findings])

    def test_asgi(self):
        r = audit_params({"type": "http", "query_string": b"a=1"}, policy="rest-api")
        self.assertTrue(r.ok)
        self.assertEqual(r.params["a"], "1")

    def test_multidict_duplicate_rejected(self):
        r = audit_params(Multi((("a", ["1", "2"]),)), policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_DUPLICATE_PARAMETER", finding_codes(r))

    def test_multi_items_duplicate_rejected(self):
        r = audit_params(MultiItems((("a", "1"), ("a", "2"))), policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_DUPLICATE_PARAMETER", finding_codes(r))

    def test_pair_iterable_duplicate_rejected(self):
        r = audit_params((("a", "1"), ("a", "2")), policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_DUPLICATE_PARAMETER", finding_codes(r))

    def test_cycle_rejected(self):
        x = {}
        x["self"] = x
        r = audit_params(x, policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_INVALID_INPUT", finding_codes(r))

    def test_surrogate_direct_key_rejected(self):
        r = audit_params({"bad" + chr(0xD800): "1"}, policy="rest-api")
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_INVALID_UNICODE", finding_codes(r))

    def test_string_input_also_accepted(self):
        r = audit_params("a=1", policy="rest-api")
        self.assertTrue(r.ok)


_SCALAR = [("s", "x", "x"), ("n", 3, "3"), ("f", 1.5, "1.5"), ("t", True, "true"), ("z", False, "false"), ("e", None, "")]
for i, (key, value, expected) in enumerate(_SCALAR):
    setattr(TestParamsMatrix, "test_scalar_conversion_%02d" % i, accepted({key: value}, key, expected))

# Replace the generic assertion with exact expectations through targeted generated tests.
_EXACT_ATTACKS = [
    ({"x": {"$ne": "1"}}, "PYQUERYCAGE_NOSQL_OPERATOR"),
    ({"x": {"constructor": "1"}}, "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
    ({"x": {"__class__": "1"}}, "PYQUERYCAGE_ATTRIBUTE_POLLUTION"),
    ({"x": {"user.password": "1"}}, "PYQUERYCAGE_DOT_PATH_TRAVERSAL"),
    ({"x": ["1"], "$ne": "2"}, "PYQUERYCAGE_NOSQL_OPERATOR"),
    ([("$ne", "1")], "PYQUERYCAGE_NOSQL_OPERATOR"),
    ([("constructor", "1")], "PYQUERYCAGE_PROTOTYPE_POLLUTION"),
]
for i, (params, code) in enumerate(_EXACT_ATTACKS):
    setattr(TestParamsMatrix, "test_exact_attack_%02d" % i, blocked(params, code))

_INVALID = [
    (None, "PYQUERYCAGE_INVALID_INPUT"),
    (object(), "PYQUERYCAGE_INVALID_INPUT"),
    ({1: "x"}, "PYQUERYCAGE_INVALID_INPUT"),
    ({"x": object()}, "PYQUERYCAGE_INVALID_INPUT"),
    ({"x": float("nan")}, "PYQUERYCAGE_INVALID_INPUT"),
    (["x"], "PYQUERYCAGE_INVALID_INPUT"),
    ([("x",)], "PYQUERYCAGE_INVALID_INPUT"),
    ([(1, "x")], "PYQUERYCAGE_INVALID_INPUT"),
    ([("x", object())], "PYQUERYCAGE_INVALID_INPUT"),
    ({"x": ["1"] * 101}, "PYQUERYCAGE_SPARSE_ARRAY"),
]
for i, (params, code) in enumerate(_INVALID):
    setattr(TestParamsMatrix, "test_invalid_input_%02d" % i, blocked(params, code))

if __name__ == "__main__":
    unittest.main()
