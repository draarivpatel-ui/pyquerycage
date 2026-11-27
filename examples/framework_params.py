"""Framework-style parameter mapping examples."""
from __future__ import annotations

from pyquerycage import audit_params


class DemoMultiDict:
    def __init__(self, values):
        self.values = values

    def lists(self):
        return list(self.values)


def main() -> None:
    plain = audit_params({"page": "1", "user": {"name": "public"}}, policy="rest-api")
    assert plain.ok
    print("plain", plain.canonical_query)

    multidict = DemoMultiDict((("tag", ["python", "security"]), ("page", ["1"])))
    policy = "rest-api"
    duplicated = audit_params(multidict, policy=policy)
    assert not duplicated.ok
    print("multidict duplicate blocked", duplicated.error_count)

    wsgi = audit_params({"QUERY_STRING": "page=1", "wsgi.version": (1, 0)}, policy="rest-api")
    assert wsgi.ok
    print("wsgi", wsgi.canonical_query)

    asgi = audit_params({"type": "http", "query_string": b"page=1"}, policy="rest-api")
    assert asgi.ok
    print("asgi", asgi.canonical_query)


if __name__ == "__main__":
    main()
