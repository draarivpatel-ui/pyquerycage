# pyquerycage

pyquerycage is a zero-dependency, standard-library-only Python security firewall for URL query strings and already parsed query parameter mappings. It combines strict percent-decoding, bounded parsing, HTTP Parameter Pollution defenses, bracket and dot path validation, Python attribute pollution detection, JavaScript prototype pollution detection, and MongoDB/NoSQL operator key detection.

The package supports Python 3.9 and newer, has no runtime dependencies, and ships a `py.typed` marker.

## Why query strings need a firewall

Query parameters are often parsed by several layers before application code sees them. A reverse proxy, a framework, a router, and a database driver can disagree about duplicate keys, percent-encoding, semicolons, bracket syntax, plus signs, dots, and nested values. Those disagreements are security relevant. They can enable HTTP Parameter Pollution, mass assignment, prototype or attribute pollution, NoSQL operator injection, sparse array memory exhaustion, and parser differential bypasses.

pyquerycage fails closed by default. It does not try to guess which conflicting value an application intended. Non-throwing audit APIs return immutable typed results with stable `PYQUERYCAGE_*` machine-readable codes. Strict parse and serialize APIs raise typed exceptions.

## Installation

```bash
python3 -m pip install pyquerycage
```

For a source checkout, use `python3 -m pip install .`.

## Quick start

```python
from pyquerycage import audit_query, parse_query, sanitize_query, serialize_query

report = audit_query("page=1&tag=python", policy="rest-api")
assert report.ok
assert report.params["page"] == "1"

params = parse_query("page=1", policy="rest-api")

clean = sanitize_query("page=1&%24ne=2", policy="rest-api")
assert clean.canonical_query == "page=1"
assert clean.removed_params == ("$ne",)

canonical = serialize_query({"q": "hello world"}, policy="strict")
assert canonical == "q=hello%20world"
```

`parse_query()` returns an immutable `FrozenDict` and raises `QueryValidationError` if any error-severity finding exists. `audit_query()` never raises for hostile query input and instead returns a `QueryAuditResult`.

## Security controls

### Bounded parsing

The policy bounds total query bytes, parameter count, decoded key bytes, decoded value bytes, nesting depth, array indexes, array length, and finding count. Oversized input is rejected before full parsing. Sparse array indexes such as `a[99999999]` are rejected before memory is allocated.

### Strict encoding validation

The parser rejects:

- truncated or malformed percent escapes
- invalid UTF-8 byte sequences
- overlong UTF-8 encodings
- encoded UTF-16 surrogate code points
- lone Python surrogate code points
- NUL bytes
- CR, LF, and other control characters
- bidirectional, zero-width, and other Unicode format characters
- nested percent-encoding when `reject_double_encoding` is enabled
- raw fragment delimiters when `reject_fragments` is enabled
- semicolon parser differentials when `reject_semicolons` is enabled

A literal plus in the first query decoding layer is treated as a space, matching common query-string behavior. Canonical serialization always emits `%20` for spaces.

### HTTP Parameter Pollution defenses

Duplicate parameter policy is configurable:

- `reject`: duplicates are errors
- `first`: the first value wins with a warning
- `last`: the last value wins with a warning
- `allow_list`: only roots named in `duplicate_allowlist` are collected as arrays

The firewall also detects case collisions such as `role` and `ROLE`, encoded key collisions such as `role` and `%72ole`, scalar versus array confusion such as `id=1&id[]=2`, and append versus explicit index confusion. Case collisions are found at every nesting level, for example `user[role]` and `user[ROLE]`.

### Bracket, dot, prototype, and attribute path defenses

Bracket paths such as `user[name]` are parsed explicitly. Arrays of objects are outside the safe subset. Dot notation is disabled unless explicitly enabled. Even when dot notation is enabled, MongoDB-style dot path keys are blocked unless `block_mongo_dot_paths` is explicitly disabled.

Dangerous key segments are detected in plain, bracket, dot, encoded, and nested-decoding forms:

- Python private and dunder attribute keys, including leading underscore segments, `__class__`, `__globals__`, `__builtins__`, `__subclasses__`, `__init__`, `__dict__`, `__mro__`, `__bases__`, and `__getattribute__`
- JavaScript prototype and object keys, including `__proto__`, `constructor`, `prototype`, `toString`, `valueOf`, and `hasOwnProperty`
- MongoDB/NoSQL operator keys, including any leading `$` key by default

### NoSQL operator injection defense

Keys such as `$ne`, `$gt`, `$where`, `$regex`, `$expr`, `$function`, `$or`, `$lookup`, and every other leading-dollar key are blocked across raw query strings, bracket notation, nested mappings, framework multidicts, WSGI query strings, and ASGI scopes. Percent-encoded forms such as `%24ne` and nested encoded forms are detected.

### Credentials in query strings

Keys that name a credential, such as `token`, `password`, `api_key`, `secret`, `session_id`, and `authorization`, are rejected by default with `PYQUERYCAGE_SECRET_IN_QUERY`, and their values are left out of the result, because query strings are copied into logs, history, and referrers. Endpoints that must accept such a key, for example a password reset link, can set `reject_secrets=False`.

### Typed schema validation

`audit_query()` and `audit_params()` accept an optional schema keyed by top-level parameter name:

```python
schema = {
    "page": {"type": "int", "minimum": 1, "maximum": 1000, "required": True},
    "sort": {"type": "enum", "values": ["new", "top"]},
    "id": {"type": "uuid"},
    "published": {"type": "iso_date"},
    "q": {"type": "str", "max_length": 80},
    "tag": {"type": "str", "multiple": True, "max_length": 30},
}

report = audit_query("page=2&sort=new&q=test", policy="rest-api", schema=schema)
```

Supported types are `str`, `int`, `float`, `bool`, `enum`, `uuid`, and `iso_date`. Numeric rules support `minimum` and `maximum` (`min` and `max` aliases are accepted). String rules support `min_length` and `max_length`. Array rules use `multiple: True`.

## Framework input helpers

`audit_params()` accepts common query mapping shapes without importing framework packages:

```python
from pyquerycage import audit_params

# Plain dictionaries
audit_params({"page": "1"})

# Nested dictionaries: the default strict policy refuses any nesting
audit_params({"page": "1", "user": {"name": "public"}}, policy="rest-api")

# Flask or Django style multidicts through .lists()
# Starlette style query mappings through .multi_items()

# WSGI environ
audit_params({"QUERY_STRING": "page=1", "wsgi.version": (1, 0)})

# ASGI scope
audit_params({"type": "http", "query_string": b"page=1"})

# Iterable pairs keep duplicates, so a repeated name is refused
audit_params([("tag", "python"), ("tag", "security")])
```

A mapping counts as an ASGI scope only when `query_string` is bytes, and as a WSGI environ only when a `wsgi.` key holds what a server puts there, such as the `wsgi.version` tuple. Any other mapping is audited as parameters.

Plain mapping values may be scalars, nested mappings, or arrays of scalars. Scalar integers, floats, booleans, strings, and `None` are converted to canonical string form. Unsupported objects are rejected.

## Canonical serialization

`serialize_query()` audits input first and then emits deterministic RFC 3986 output:

- only unreserved characters remain unescaped
- uppercase percent triplets
- spaces as `%20`, never plus
- deterministic key ordering
- stable array order
- bracket structure emitted in encoded form
- nested keys that look like array indexes, such as `0` or `-1`, raise `PYQUERYCAGE_SERIALIZATION_ERROR`; `audit_params` accepts them and leaves `canonical_query` empty

Example:

```python
serialize_query({"user": {"name": "Ada Lovelace"}}, policy="rest-api")
# user%5Bname%5D=Ada%20Lovelace
```

### Literal percent signs

Serialization treats keys and values as decoded text. With the `rest-api` policy,
`{"x": "%41"}` becomes `x=%2541`. Parsing this output with the same policy
raises `QueryValidationError` with code `PYQUERYCAGE_DOUBLE_ENCODING` because
one decoding pass leaves a percent sign followed by two hexadecimal digits.
This applies to keys too. Literal `%zz` and `100%` round-trip normally.

If your application needs literal percent triplets, a policy with
`reject_double_encoding=False` preserves `%41` as text. Use that option only
when downstream code will not decode the result again.

## Policies

Built-in presets:

| Preset | Use |
| --- | --- |
| `strict` | Default flat key-value policy with RFC 3986 unreserved key names |
| `rest-api` | Bounded nested bracket and array support for APIs |
| `search` | Larger bounded search and filter queries |
| `oauth-callback` | Small flat callback parameter surface |

Custom policies are immutable `QueryPolicy` values:

```python
from pyquerycage import REST_API_POLICY, audit_query

policy = REST_API_POLICY.replace(
    duplicate_policy="allow_list",
    duplicate_allowlist=("tag",),
    allowed_params=("page", "tag", "q"),
)
report = audit_query("tag=a&tag=b", policy=policy)
```

Policy mappings with a `preset` key are also accepted. Invalid policy types, unknown fields, contradictory array bounds, and non-boolean switches raise `QueryPolicyError`.

## Result model

`QueryAuditResult` is immutable and contains:

- `ok` / `safe`: true only when no error-severity finding exists and the finding cap was not reached
- `params`: immutable parsed parameter tree
- `findings`: immutable `QueryFinding` values with stable codes and no parameter values
- `stats`: byte, parameter, entry, depth, duplicate, array, and truncation accounting
- `policy`: immutable resolved policy
- `canonical_query`: canonical serialization of the accepted tree
- `removed_params` and `changed`: sanitizer metadata

`QueryCageError` and its subclasses carry `.code`, `.detail`, `.param`, and `.index` fields. Codes are stable and use the `PYQUERYCAGE_*` prefix.

## CLI

```bash
pyquerycage audit 'page=1&tag=python' --policy rest-api --json
pyquerycage parse 'page=1' --policy rest-api
pyquerycage sanitize 'page=1&%24ne=2' --policy rest-api --json
printf '{"page":"1"}' | pyquerycage check-params --policy rest-api --json
```

Every subcommand reads standard input when its input argument is omitted. `--strict` forces the strict policy. `--schema` accepts a JSON object schema. Exit code `0` means allowed, `1` means blocked or sanitized content was removed, and `2` means usage or input error. Hostile input is handled without tracebacks.

## Security model and limitations

pyquerycage validates input before framework or database interpretation. It cannot enforce how an application later uses accepted data. Applications should still use parameterized database APIs, least-privilege credentials, server-side authorization, and schema validation at trust boundaries. If an application intentionally needs dot paths, private leading-underscore keys, semicolons, or repeated decoding, those policy switches can be changed explicitly, but doing so weakens the default boundary.

## License

MIT. See `LICENSE`.
