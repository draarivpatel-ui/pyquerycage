"""Generated strict encoding, Unicode, and delimiter matrix tests."""
from __future__ import annotations

import unittest

from pyquerycage import REST_API_POLICY, audit_query, parse_query
from pyquerycage.errors import QueryValidationError

from helpers import finding_codes


def _blocked_case(query, expected_code, policy="rest-api"):
    def test(self):
        result = audit_query(query, policy=policy)
        self.assertFalse(result.ok, query)
        self.assertIn(expected_code, finding_codes(result), repr([f.to_dict() for f in result.findings]))
    return test


def _allowed_case(query, key, value):
    def test(self):
        result = audit_query(query, policy="rest-api")
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.params[key], value)
    return test


class TestEncodingMatrix(unittest.TestCase):
    def test_empty_query_is_allowed(self):
        result = audit_query("", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(len(result.params), 0)

    def test_question_mark_is_stripped_once(self):
        result = audit_query("?a=1", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.params["a"], "1")

    def test_double_question_mark_remains_in_key(self):
        result = audit_query("??a=1", policy="rest-api")
        self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
        self.assertEqual(result.params["?a"], "1")

    def test_empty_segments_are_ignored(self):
        result = audit_query("&&a=1&&", policy="rest-api")
        self.assertTrue(result.ok)
        self.assertEqual(result.stats.param_count, 1)

    def test_bytes_input_valid(self):
        result = audit_query(b"a=1", policy="rest-api")
        self.assertTrue(result.ok)

    def test_bytes_input_invalid_utf8(self):
        result = audit_query(b"a=\xff", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn("PYQUERYCAGE_INVALID_ENCODING", finding_codes(result))

    def test_parse_raises_for_invalid_percent(self):
        with self.assertRaises(QueryValidationError):
            parse_query("a=%zz", policy="rest-api")


_INVALID_PERCENT = [
    "%",
    "%0",
    "%G0",
    "%0G",
    "%zz",
    "%%41",
    "a%",
    "a%1",
    "a=%",
    "a=%1",
    "a=%G0",
    "a=%0G",
    "%=1",
    "%x=1",
    "a=%%",
    "a=%u0041",
    "a=%-1",
    "a=%+1",
    "a=% 1",
    "a=%1 ",
    "a=%C",
    "a=%C3%",
    "a=%C3%A",
    "a=abc%",
]

for _index, _query in enumerate(_INVALID_PERCENT):
    setattr(
        TestEncodingMatrix,
        "test_invalid_percent_%02d" % _index,
        _blocked_case(_query, "PYQUERYCAGE_INVALID_ENCODING"),
    )

_INVALID_UTF8 = [
    "%80",
    "%BF",
    "%C0%80",
    "%C1%BF",
    "%C2",
    "%E0%80%80",
    "%E0%A0",
    "%ED%A0%80",
    "%ED%BF%BF",
    "%F0%80%80%80",
    "%F0%90%80",
    "%F4%90%80%80",
    "%F5%80%80%80",
    "%F8%88%80%80%80",
    "%C3%28",
    "%E2%28%A1",
    "%E2%82%28",
    "%F0%28%8C%BC",
    "%F0%90%28%BC",
    "%F0%90%8C%28",
    "%E0%9F%80",
    "%F0%8F%80%80",
]

for _index, _encoded in enumerate(_INVALID_UTF8):
    setattr(
        TestEncodingMatrix,
        "test_invalid_utf8_key_%02d" % _index,
        _blocked_case("a=" + _encoded, "PYQUERYCAGE_INVALID_ENCODING"),
    )

_VALID_DECODING = [
    ("%41=1", "A", "1"),
    ("a=hello+world", "a", "hello world"),
    ("a=hello%20world", "a", "hello world"),
    ("a=%E2%82%AC", "a", "\u20ac"),
    ("caf%C3%A9=v", "caf\u00e9", "v"),
    ("a=%2B", "a", "+"),
    ("a=%25", "a", "%"),
    ("bare", "bare", ""),
    ("a=", "a", ""),
    ("a=%7E", "a", "~"),
    ("%26=1", "&", "1"),
    ("a=%26", "a", "&"),
    ("%3D=1", "=", "1"),
    ("a=%3D", "a", "="),
    ("a=%5B", "a", "["),
    ("a=%5D", "a", "]"),
    ("a=%23", "a", "#"),
    ("a=%3B", "a", ";"),
    ("a=%F0%9F%90%8D", "a", "\U0001f40d"),
    ("a=+%2B+", "a", " + "),
]

for _index, _case in enumerate(_VALID_DECODING):
    _query, _key, _value = _case
    if _query == "a=%3B":
        continue
    setattr(TestEncodingMatrix, "test_valid_decoding_%02d" % _index, _allowed_case(_query, _key, _value))

_FORBIDDEN = [
    (0x00, "PYQUERYCAGE_NUL_BYTE"),
    (0x09, "PYQUERYCAGE_CONTROL_CHARACTER"),
    (0x0A, "PYQUERYCAGE_CRLF_INJECTION"),
    (0x0D, "PYQUERYCAGE_CRLF_INJECTION"),
    (0x1B, "PYQUERYCAGE_CONTROL_CHARACTER"),
    (0x1F, "PYQUERYCAGE_CONTROL_CHARACTER"),
    (0x7F, "PYQUERYCAGE_CONTROL_CHARACTER"),
    (0x85, "PYQUERYCAGE_CONTROL_CHARACTER"),
    (0x2028, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x2029, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x200B, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x200C, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x200D, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x202A, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x202E, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x2066, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0xFEFF, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
    (0x00AD, "PYQUERYCAGE_BIDI_OR_FORMAT_CHARACTER"),
]


def _forbidden_key_case(codepoint, expected):
    char = chr(codepoint)
    def test(self):
        result = audit_query("k" + char + "=1", policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn(expected, finding_codes(result))
    return test


def _forbidden_value_case(codepoint, expected):
    char = chr(codepoint)
    def test(self):
        result = audit_query("k=1" + char, policy="rest-api")
        self.assertFalse(result.ok)
        self.assertIn(expected, finding_codes(result))
    return test


for _index, (_codepoint, _expected) in enumerate(_FORBIDDEN):
    setattr(TestEncodingMatrix, "test_forbidden_key_%02d" % _index, _forbidden_key_case(_codepoint, _expected))
    setattr(TestEncodingMatrix, "test_forbidden_value_%02d" % _index, _forbidden_value_case(_codepoint, _expected))


_DOUBLE_ENCODING = [
    ("%2524ne=1", "PYQUERYCAGE_DOUBLE_ENCODING"),
    ("%2541=1", "PYQUERYCAGE_DOUBLE_ENCODING"),
    ("a=%252F", "PYQUERYCAGE_DOUBLE_ENCODING"),
    ("a=%2524ne", "PYQUERYCAGE_DOUBLE_ENCODING"),
    ("%252E%252E=1", "PYQUERYCAGE_DOUBLE_ENCODING"),
    ("%25255F%25255Fclass%25255F%25255F=1", "PYQUERYCAGE_DOUBLE_ENCODING"),
]

for _index, (_query, _code) in enumerate(_DOUBLE_ENCODING):
    setattr(TestEncodingMatrix, "test_double_encoding_%02d" % _index, _blocked_case(_query, _code))


def _double_encoded_nosql_shadow(self):
    result = audit_query("%2524ne=1", policy="rest-api")
    self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", finding_codes(result))


def _double_encoding_disabled_value_literal(self):
    policy = REST_API_POLICY.replace(reject_double_encoding=False)
    result = audit_query("a=%252F", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
    self.assertEqual(result.params["a"], "%2F")


def _double_encoding_disabled_nosql_still_blocked(self):
    policy = REST_API_POLICY.replace(reject_double_encoding=False)
    result = audit_query("%2524ne=1", policy=policy)
    self.assertFalse(result.ok)
    self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", finding_codes(result))


TestEncodingMatrix.test_double_encoded_nosql_shadow = _double_encoded_nosql_shadow
TestEncodingMatrix.test_double_encoding_disabled_value_literal = _double_encoding_disabled_value_literal
TestEncodingMatrix.test_double_encoding_disabled_nosql_still_blocked = _double_encoding_disabled_nosql_still_blocked

_DELIMITER_CASES = [
    ("a=1#fragment", "PYQUERYCAGE_FRAGMENT_SMUGGLING"),
    ("#a=1", "PYQUERYCAGE_FRAGMENT_SMUGGLING"),
    ("a#b=1", "PYQUERYCAGE_FRAGMENT_SMUGGLING"),
    ("a=1;role=admin", "PYQUERYCAGE_SEMICOLON_DELIMITER"),
    ("a;b=1", "PYQUERYCAGE_SEMICOLON_DELIMITER"),
    ("a=%3B", "PYQUERYCAGE_SEMICOLON_DELIMITER"),
    ("%3Ba=1", "PYQUERYCAGE_SEMICOLON_DELIMITER"),
]

for _index, (_query, _code) in enumerate(_DELIMITER_CASES):
    setattr(TestEncodingMatrix, "test_delimiter_%02d" % _index, _blocked_case(_query, _code))


def _semicolon_disabled_allows_literal(self):
    policy = REST_API_POLICY.replace(reject_semicolons=False)
    result = audit_query("a=%3B", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
    self.assertEqual(result.params["a"], ";")


def _fragment_disabled_allows_raw_fragment_text(self):
    policy = REST_API_POLICY.replace(reject_fragments=False)
    result = audit_query("a=1#x", policy=policy)
    self.assertTrue(result.ok, repr([f.to_dict() for f in result.findings]))
    self.assertEqual(result.params["a"], "1#x")


TestEncodingMatrix.test_semicolon_disabled_allows_literal = _semicolon_disabled_allows_literal
TestEncodingMatrix.test_fragment_disabled_allows_raw_fragment_text = _fragment_disabled_allows_raw_fragment_text

if __name__ == "__main__":
    unittest.main()
