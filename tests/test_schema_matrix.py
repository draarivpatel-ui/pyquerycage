"""Generated typed schema validation matrix tests."""
from __future__ import annotations

import unittest

from pyquerycage import QueryPolicyError, audit_params, audit_query

from helpers import finding_codes


def q(params, schema):
    return audit_params(params, policy="rest-api", schema=schema)


def expect(schema, params, code):
    def test(self):
        result = q(params, schema)
        self.assertFalse(result.ok)
        self.assertIn(code, finding_codes(result), repr([x.to_dict() for x in result.findings]))
    return test


def valid(schema, params, key, value):
    def test(self):
        result = q(params, schema)
        self.assertTrue(result.ok, repr([x.to_dict() for x in result.findings]))
        self.assertEqual(result.params[key], value)
    return test


class TestSchemaMatrix(unittest.TestCase):
    def test_required_missing(self):
        r = q({}, {"id": {"type": "int", "required": True}})
        self.assertFalse(r.ok)
        self.assertIn("PYQUERYCAGE_SCHEMA_REQUIRED", finding_codes(r))

    def test_required_present(self):
        r = q({"id": "1"}, {"id": {"type": "int", "required": True}})
        self.assertTrue(r.ok)

    def test_multiple_shape_pass(self):
        r = q({"tag": ["a", "b"]}, {"tag": {"type": "str", "multiple": True}})
        self.assertTrue(r.ok)

    def test_multiple_shape_scalar_fails(self):
        r = q({"tag": "a"}, {"tag": {"type": "str", "multiple": True}})
        self.assertIn("PYQUERYCAGE_SCHEMA_SHAPE", finding_codes(r))

    def test_scalar_shape_array_fails(self):
        r = q({"tag": ["a"]}, {"tag": {"type": "str"}})
        self.assertIn("PYQUERYCAGE_SCHEMA_SHAPE", finding_codes(r))

    def test_shorthand_type(self):
        r = q({"id": "3"}, {"id": "int"})
        self.assertTrue(r.ok)


_INT_VALID = ["0", "1", "-1", "+1", "001", "999999999999999999"]
for i, value in enumerate(_INT_VALID):
    setattr(TestSchemaMatrix, "test_int_valid_%02d" % i, valid({"n": {"type": "int", "minimum": -1000000000000000000, "maximum": 1000000000000000000}}, {"n": value}, "n", value))

_INT_INVALID = ["", "x", "1.0", "1e2", "--1", "+", "-", "1 ", " 1", "0x10", "9" * 200]
for i, value in enumerate(_INT_INVALID):
    setattr(TestSchemaMatrix, "test_int_invalid_%02d" % i, expect({"n": "int"}, {"n": value}, "PYQUERYCAGE_SCHEMA_TYPE"))

for i, (value, lo, hi) in enumerate([("0", 1, 5), ("6", 1, 5), ("-2", -1, 5), ("10", 1, 5)]):
    setattr(TestSchemaMatrix, "test_int_range_%02d" % i, expect({"n": {"type": "int", "minimum": lo, "maximum": hi}}, {"n": value}, "PYQUERYCAGE_SCHEMA_RANGE"))

_FLOAT_VALID = ["0", "1.5", "-1.5", "+.5", "1.", "1e3", "1E-3", "0.0001"]
for i, value in enumerate(_FLOAT_VALID):
    setattr(TestSchemaMatrix, "test_float_valid_%02d" % i, valid({"n": {"type": "float"}}, {"n": value}, "n", value))

_FLOAT_INVALID = ["", "x", "nan", "inf", "-inf", "1..2", "1e", "1e+", "1e9999", ".", "+"]
for i, value in enumerate(_FLOAT_INVALID):
    setattr(TestSchemaMatrix, "test_float_invalid_%02d" % i, expect({"n": {"type": "float"}}, {"n": value}, "PYQUERYCAGE_SCHEMA_TYPE"))

for i, (value, lo, hi) in enumerate([("0.5", 1.0, 5.0), ("6.0", 1.0, 5.0), ("-2.0", -1.0, 5.0)]):
    setattr(TestSchemaMatrix, "test_float_range_%02d" % i, expect({"n": {"type": "float", "minimum": lo, "maximum": hi}}, {"n": value}, "PYQUERYCAGE_SCHEMA_RANGE"))

_BOOL_VALID = ["true", "false", "1", "0", "yes", "no", "on", "off", "TRUE", "False"]
for i, value in enumerate(_BOOL_VALID):
    setattr(TestSchemaMatrix, "test_bool_valid_%02d" % i, valid({"b": "bool"}, {"b": value}, "b", value))

_BOOL_INVALID = ["", "y", "n", "2", "truthy", "enabled", "01"]
for i, value in enumerate(_BOOL_INVALID):
    setattr(TestSchemaMatrix, "test_bool_invalid_%02d" % i, expect({"b": "bool"}, {"b": value}, "PYQUERYCAGE_SCHEMA_TYPE"))

_ENUM_SCHEMA = {"color": {"type": "enum", "values": ["red", "blue"]}}
for i, value in enumerate(["red", "blue"]):
    setattr(TestSchemaMatrix, "test_enum_valid_%02d" % i, valid(_ENUM_SCHEMA, {"color": value}, "color", value))
for i, value in enumerate(["green", "RED", "", " red", "red "]):
    setattr(TestSchemaMatrix, "test_enum_invalid_%02d" % i, expect(_ENUM_SCHEMA, {"color": value}, "PYQUERYCAGE_SCHEMA_ENUM"))

_UUID_VALID = [
    "00000000-0000-0000-0000-000000000000",
    "123e4567-e89b-12d3-a456-426614174000",
    "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
]
for i, value in enumerate(_UUID_VALID):
    setattr(TestSchemaMatrix, "test_uuid_valid_%02d" % i, valid({"id": "uuid"}, {"id": value}, "id", value))

_UUID_INVALID = ["", "x", "123e4567e89b12d3a456426614174000", "{123e4567-e89b-12d3-a456-426614174000}", "123e4567-e89b-12d3-a456-42661417400g", "123e4567-e89b-12d3-a456-42661417400000"]
for i, value in enumerate(_UUID_INVALID):
    setattr(TestSchemaMatrix, "test_uuid_invalid_%02d" % i, expect({"id": "uuid"}, {"id": value}, "PYQUERYCAGE_SCHEMA_FORMAT"))

_DATE_VALID = ["2026-01-01", "2024-02-29", "0001-01-01", "9999-12-31"]
for i, value in enumerate(_DATE_VALID):
    setattr(TestSchemaMatrix, "test_date_valid_%02d" % i, valid({"d": "iso_date"}, {"d": value}, "d", value))

_DATE_INVALID = ["2026-02-29", "2023-02-29", "2026-13-01", "2026-00-01", "2026-01-00", "2026-1-1", "01-01-2026", "2026/01/01", "", "2026-01-32", "2026-04-31"]
for i, value in enumerate(_DATE_INVALID):
    setattr(TestSchemaMatrix, "test_date_invalid_%02d" % i, expect({"d": "iso_date"}, {"d": value}, "PYQUERYCAGE_SCHEMA_FORMAT"))

_STR_SCHEMA = {"s": {"type": "str", "min_length": 2, "max_length": 4}}
for i, value in enumerate(["ab", "abc", "abcd"]):
    setattr(TestSchemaMatrix, "test_str_valid_%02d" % i, valid(_STR_SCHEMA, {"s": value}, "s", value))
for i, value in enumerate(["", "a", "abcde", "abcdef"]):
    setattr(TestSchemaMatrix, "test_str_invalid_%02d" % i, expect(_STR_SCHEMA, {"s": value}, "PYQUERYCAGE_SCHEMA_LENGTH"))

_INVALID_SCHEMAS = [
    {"x": {"type": "missing"}},
    {"x": {"type": "enum"}},
    {"x": {"type": "str", "values": ["a"]}},
    {"x": {"type": "int", "minimum": 5, "maximum": 1}},
    {"x": {"type": "str", "min_length": 5, "max_length": 1}},
    {"x": {"type": "int", "unknown": 1}},
    {"x\x00": {"type": "str"}},
]
for i, schema in enumerate(_INVALID_SCHEMAS):
    def make(schema=schema):
        def test(self):
            with self.assertRaises(QueryPolicyError):
                q({}, schema)
        return test
    setattr(TestSchemaMatrix, "test_invalid_schema_%02d" % i, make())

if __name__ == "__main__":
    unittest.main()
