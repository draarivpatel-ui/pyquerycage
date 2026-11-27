"""Basic pyquerycage usage."""
from __future__ import annotations

from pyquerycage import audit_query, parse_query, sanitize_query, serialize_query


def main() -> None:
    report = audit_query("page=1&tag=python", policy="rest-api")
    assert report.ok
    assert report.params["page"] == "1"
    print("audit", report.ok, report.canonical_query)

    parsed = parse_query("page=1&tag=python", policy="rest-api")
    print("parsed", sorted(parsed.keys()))

    clean = sanitize_query("page=1&%24ne=2", policy="rest-api")
    assert clean.canonical_query == "page=1"
    print("sanitized", clean.canonical_query, list(clean.removed_params))

    canonical = serialize_query({"q": "hello world"}, policy="strict")
    assert canonical == "q=hello%20world"
    print("canonical", canonical)


if __name__ == "__main__":
    main()
