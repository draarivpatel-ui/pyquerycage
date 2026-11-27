"""Typed schema and sanitization example."""
from __future__ import annotations

from pyquerycage import audit_query, sanitize_query


def main() -> None:
    schema = {
        "page": {"type": "int", "minimum": 1, "maximum": 1000, "required": True},
        "sort": {"type": "enum", "values": ["new", "top"]},
        "q": {"type": "str", "max_length": 80},
    }
    valid = audit_query("page=2&sort=new&q=security", policy="rest-api", schema=schema)
    assert valid.ok
    print("schema valid", valid.params["page"])

    invalid = audit_query("page=0&sort=other", policy="rest-api", schema=schema)
    assert not invalid.ok
    print("schema blocked", sorted({finding.code for finding in invalid.findings}))

    clean = sanitize_query("page=2&sort=new&constructor=bad", policy="rest-api", schema=schema)
    assert clean.canonical_query == "page=2&sort=new"
    print("sanitized", clean.canonical_query, list(clean.removed_params))


if __name__ == "__main__":
    main()
