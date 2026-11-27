"""CLI behavior and repository hygiene tests."""
from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path

from helpers import ROOT, run_cli


class TestCli(unittest.TestCase):
    def assert_no_traceback(self, result):
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertNotIn(b"Traceback", result.stdout)

    def test_version(self):
        r = run_cli(["--version"])
        self.assertEqual(r.returncode, 0)
        self.assertIn(b"pyquerycage 1.0.0", r.stdout)

    def test_audit_valid_json(self):
        r = run_cli(["audit", "page=1", "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(r.stdout)["ok"])

    def test_audit_invalid_json_exit_one(self):
        r = run_cli(["audit", "a=1&a=2", "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 1)
        payload = json.loads(r.stdout)
        self.assertFalse(payload["ok"])
        self.assertIn("PYQUERYCAGE_DUPLICATE_PARAMETER", {x["code"] for x in payload["findings"]})

    def test_parse_valid_json(self):
        r = run_cli(["parse", "page=1", "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["params"], {"page": "1"})

    def test_parse_invalid_exit_one(self):
        r = run_cli(["parse", "%zz=1", "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 1)
        self.assert_no_traceback(r)

    def test_sanitize_malicious_exit_one(self):
        r = run_cli(["sanitize", "page=1&%24ne=2", "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 1)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["canonical_query"], "page=1")
        self.assertEqual(payload["removed_params"], ["$ne"])

    def test_sanitize_safe_exit_zero(self):
        r = run_cli(["sanitize", "page=1", "--policy", "rest-api"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), b"page=1")

    def test_check_params_valid(self):
        r = run_cli(["check-params", '{"page":"1"}', "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(r.stdout)["ok"])

    def test_check_params_nested_valid(self):
        r = run_cli(["check-params", '{"user":{"name":"ada"}}', "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 0)

    def test_check_params_nosql_blocked(self):
        r = run_cli(["check-params", '{"user":{"$ne":"x"}}', "--policy", "rest-api", "--json"])
        self.assertEqual(r.returncode, 1)
        self.assert_no_traceback(r)

    def test_check_params_invalid_json_exit_two(self):
        r = run_cli(["check-params", "{", "--json"])
        self.assertEqual(r.returncode, 2)
        self.assert_no_traceback(r)

    def test_check_params_scalar_json_exit_two(self):
        r = run_cli(["check-params", "1", "--json"])
        self.assertEqual(r.returncode, 2)

    def test_stdin_audit(self):
        r = run_cli(["audit", "--policy", "rest-api", "--json"], input_bytes=b"a=1\n")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(json.loads(r.stdout)["ok"])

    def test_stdin_oversized(self):
        r = run_cli(["audit", "--json"], input_bytes=b"a=" + b"x" * 5000)
        self.assertEqual(r.returncode, 2)
        self.assert_no_traceback(r)

    def test_schema_valid(self):
        schema = '{"page":{"type":"int","minimum":1}}'
        r = run_cli(["audit", "page=2", "--policy", "rest-api", "--schema", schema, "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_schema_blocked(self):
        schema = '{"page":{"type":"int","minimum":2}}'
        r = run_cli(["audit", "page=1", "--policy", "rest-api", "--schema", schema, "--json"])
        self.assertEqual(r.returncode, 1)

    def test_schema_invalid_json_exit_two(self):
        r = run_cli(["audit", "page=1", "--schema", "{", "--json"])
        self.assertEqual(r.returncode, 2)
        self.assert_no_traceback(r)

    def test_strict_overrides_policy(self):
        r = run_cli(["audit", "a[b]=1", "--policy", "rest-api", "--strict", "--json"])
        self.assertEqual(r.returncode, 1)

    def test_human_audit_output(self):
        r = run_cli(["audit", "a=1&a=2", "--policy", "rest-api"])
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"safe=false", r.stdout)

    def test_no_command_exit_two(self):
        r = run_cli([])
        self.assertEqual(r.returncode, 2)
        self.assert_no_traceback(r)

    def test_nul_input_no_traceback(self):
        r = run_cli(["audit", "--json"], input_bytes=b"a=%00")
        self.assertEqual(r.returncode, 1)
        self.assert_no_traceback(r)


class TestRepoHygiene(unittest.TestCase):
    def tracked_files(self):
        proc = subprocess.run(["git", "ls-files", "-z"], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if proc.returncode == 0 and proc.stdout:
            return [ROOT / part.decode("utf-8") for part in proc.stdout.split(b"\0") if part]
        output = []
        for base, dirs, files in os.walk(str(ROOT)):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "build", "dist") and not d.endswith(".egg-info")]
            for name in files:
                if name.endswith((".pyc", ".pyo")) or name == ".DS_Store":
                    continue
                output.append(Path(base) / name)
        return output

    def read_files(self):
        return [(path, path.read_bytes()) for path in self.tracked_files() if path.is_file() and path.stat().st_size < 3000000]

    def test_hygiene_file_discovery_nonempty(self):
        self.assertGreater(len(self.tracked_files()), 20)

    def test_no_em_or_en_dash_bytes(self):
        bad = []
        for path, data in self.read_files():
            if b"\xe2\x80\x94" in data or b"\xe2\x80\x93" in data:
                bad.append(str(path.relative_to(ROOT)))
        self.assertEqual(bad, [])

    def test_no_local_user_paths(self):
        needle = b"/" + b"Users" + b"/"
        bad = [str(path.relative_to(ROOT)) for path, data in self.read_files() if needle in data]
        self.assertEqual(bad, [])

    def test_no_common_private_mailbox(self):
        import re
        pattern = re.compile(rb"[A-Za-z0-9._%+-]+@(gmail|outlook|hotmail|yahoo|icloud)\.", re.I)
        bad = [str(path.relative_to(ROOT)) for path, data in self.read_files() if pattern.search(data)]
        self.assertEqual(bad, [])

    def test_no_coauthor_trailer(self):
        needle = b"Co-" + b"Authored" + b"-By"
        bad = [str(path.relative_to(ROOT)) for path, data in self.read_files() if needle in data]
        self.assertEqual(bad, [])

    def test_no_build_artifacts_tracked_or_present_in_source_tree(self):
        names = [str(path.relative_to(ROOT)) for path in self.tracked_files()]
        self.assertFalse(any("__pycache__" in name or name.endswith(".pyc") for name in names))
        self.assertFalse(any(name.startswith(("build/", "dist/")) or ".egg-info" in name for name in names))

    def test_python_files_utf8(self):
        for path, data in self.read_files():
            if path.suffix == ".py":
                data.decode("utf-8", "strict")

    def test_pyproject_version_and_python(self):
        text = (ROOT / "pyproject.toml").read_text()
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn("dependencies = []", text)

    def test_py_typed_exists(self):
        self.assertTrue((ROOT / "src" / "pyquerycage" / "py.typed").is_file())

    def test_publish_workflow_is_oidc_release_only(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text()
        self.assertIn("types: [published]", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertRegex(text, r"pypa/gh-action-pypi-publish@[0-9a-f]{40}")

    def test_ci_python_matrix(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn(version, text)
        self.assertIn("ubuntu-24.04", text)

    def test_scripts_check_dist_exists(self):
        self.assertTrue((ROOT / "scripts" / "check_dist.py").is_file())

    def test_examples_exist(self):
        self.assertEqual(len(list((ROOT / "examples").glob("*.py"))), 3)

    def test_no_modern_union_syntax_in_source(self):
        import re
        pattern = re.compile(rb"\)\s*\|\s*(None|str|int|bool|dict|list|tuple)")
        bad = []
        for path, data in self.read_files():
            if path.suffix == ".py" and "src" in path.parts and pattern.search(data):
                bad.append(str(path.relative_to(ROOT)))
        self.assertEqual(bad, [])

    def test_security_docs_exist(self):
        for name in ("README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md"):
            self.assertTrue((ROOT / name).is_file(), name)


if __name__ == "__main__":
    unittest.main()
