"""Deterministic parser fuzz invariant tests."""
from __future__ import annotations

import random
import unittest

from pyquerycage import audit_params, audit_query

_ALPHABET = "abcXYZ012%&=[]$.#;+_-$"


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


class TestFuzz(unittest.TestCase):
    pass


def query_case(seed):
    def test(self):
        result = audit_query(make_query(seed), policy="rest-api")
        self.assertIsInstance(result.ok, bool)
        self.assertLessEqual(len(result.findings), result.policy.max_findings)
        self.assertGreaterEqual(result.stats.byte_length, 0)
    return test


def params_case(seed):
    def test(self):
        result = audit_params(make_params(seed), policy="rest-api")
        self.assertIsInstance(result.ok, bool)
        self.assertLessEqual(len(result.findings), result.policy.max_findings)
    return test


for seed in range(70):
    setattr(TestFuzz, "test_query_fuzz_%03d" % seed, query_case(seed))
for seed in range(30):
    setattr(TestFuzz, "test_params_fuzz_%03d" % seed, params_case(seed))

if __name__ == "__main__":
    unittest.main()
