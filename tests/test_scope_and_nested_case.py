import unittest
from wsgiref.util import setup_testing_defaults

from pyquerycage import QuerySerializationError, audit_params, audit_query, sanitize_query, serialize_query


class ScopeAndNestedCaseTests(unittest.TestCase):
    def codes(self, result):
        return [item.code for item in result.findings if item.severity == "error"]

    def test_parsed_parameters_cannot_pose_as_a_server_scope(self):
        for extra in ({"type": "http", "query_string": "a=1"}, {"QUERY_STRING": "a=1", "wsgi.x": "1"}, {"QUERY_STRING": "a=1", "wsgi.version": ["1"]}):
            value = dict(extra)
            value["$where"] = "x"
            result = audit_params(value, policy="rest-api")
            self.assertFalse(result.ok, extra)
            self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", self.codes(result))
            with self.assertRaises(QuerySerializationError):
                serialize_query(value, policy="rest-api")

    def test_wsgi_without_query_string_has_no_parameters(self):
        environ = {}
        setup_testing_defaults(environ)
        environ.pop("QUERY_STRING", None)
        result = audit_params(environ)
        self.assertTrue(result.ok, self.codes(result))
        self.assertEqual(dict(result.params), {})
        self.assertEqual(environ["wsgi.input"].tell(), 0)

    def test_real_server_scopes_still_work(self):
        self.assertEqual(dict(audit_params({"type": "http", "query_string": b"page=1", "path": "/"}).params), {"page": "1"})
        self.assertEqual(dict(audit_params({"QUERY_STRING": "page=1", "wsgi.version": (1, 0), "wsgi.url_scheme": "http"}).params), {"page": "1"})
        self.assertEqual(dict(audit_params({"type": "http", "query_string": "x"}, policy="rest-api").params), {"type": "http", "query_string": "x"})

    def test_more_credential_names(self):
        for name in ("pwd", "auth_token", "authToken", "access_key", "secret_key", "x-api-key", "new_password", "PHPSESSID", "user[passphrase]"):
            result = audit_query(name + "=zz", policy="rest-api")
            self.assertIn("PYQUERYCAGE_SECRET_IN_QUERY", self.codes(result), name)
            self.assertNotIn("zz", repr(result.params))
        for name in ("page_token", "token_type", "author", "session", "signature", "passenger", "key", "keyword"):
            self.assertTrue(audit_query(name + "=zz", policy="rest-api").ok, name)

    def test_numeric_object_keys_are_not_written_as_array_items(self):
        for value in ({"a": {"0": "x"}}, {"a": {"b": {"5": "x"}}}, {"a": {"-1": "x"}}):
            result = audit_params(value, policy="rest-api")
            self.assertTrue(result.ok)
            self.assertEqual(result.canonical_query, "")
            with self.assertRaises(QuerySerializationError):
                serialize_query(value, policy="rest-api")
        self.assertEqual(serialize_query({"0": "x", "a": ["y"]}, policy="rest-api"), "0=x&a%5B%5D=y")

    def test_nested_names_that_differ_only_by_case(self):
        for query in ("user[role]=1&user[ROLE]=2", "a[b][c]=1&a[B][d]=2", "a[b][]=1&a[B][]=2"):
            self.assertIn("PYQUERYCAGE_CASE_COLLISION", self.codes(audit_query(query, policy="rest-api")), query)
        self.assertIn("PYQUERYCAGE_CASE_COLLISION", self.codes(audit_params({"user": {"role": "1", "ROLE": "2"}}, policy="rest-api")))
        self.assertTrue(audit_query("a[role]=1&b[ROLE]=2&c[x][]=1&c[x][]=2", policy="rest-api").ok)
        self.assertTrue(audit_query("user[role]=1&user[ROLE]=2", policy="rest-api", reject_case_collisions=False).ok)

    def test_decoded_json_cannot_pose_as_an_environ(self):
        for value in (1, 1.5, True, None, "1", ["1"], {"a": "1"}, ("1",)):
            result = audit_params({"QUERY_STRING": "a=1", "wsgi.x": value, "$where": "x"}, policy="rest-api")
            self.assertIn("PYQUERYCAGE_NOSQL_OPERATOR", self.codes(result), repr(value))
        environ = {"QUERY_STRING": "page=1"}
        setup_testing_defaults(environ)
        self.assertEqual(dict(audit_params(environ).params), {"page": "1"})

    def test_sanitizing_keeps_the_other_parameters(self):
        result = sanitize_query({"a": {"0": "x"}, "page": "1"}, policy="rest-api")
        self.assertEqual((dict(result.params), result.removed_params), ({"page": "1"}, ("a",)))


if __name__ == "__main__":
    unittest.main()
