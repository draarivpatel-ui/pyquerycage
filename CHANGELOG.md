# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

## [1.1.3] - 2027-01-02

### Changed

- The README example with nested parameters uses `policy="rest-api"`. The default strict policy refuses nesting.
- The `policy` field of `QueryAuditResult` names its type, `QueryPolicy`, so `mypy --strict` can check code that reads it. Before, the field was `Any`.

## [1.1.2] - 2026-12-26

### Fixed

- WSGI requests without `QUERY_STRING` are read as empty queries when `wsgi.version` is `(1, 0)` and `wsgi.input` is readable.
- `QueryCage` methods now declare their result types for type checkers.

### Changed

- The README explains literal percent triplets in queries.

## [1.1.1] - 2026-12-24

### Fixed

- Corrected the README installation instructions for the published package.
- Removed the production-grade label from the README introduction.

## [1.1.0] - 2026-12-23

### Fixed

- WSGI `QUERY_STRING` is read as PEP 3333 latin-1 transport bytes, so raw UTF-8 in the query decodes as it does in Django and Werkzeug.
- Parsed parameters can no longer be taken for an ASGI scope or a WSGI environ. A scope needs `query_string` as bytes, an environ needs `wsgi.version` as a tuple or a stream such as `wsgi.input`.
- Nested names that differ only by case are reported as `PYQUERYCAGE_CASE_COLLISION`.
- `serialize_query` raises an error for nested keys that would be read back as array indexes.

### Changed

- More credential names are rejected by default, for example `pwd`, `auth_token`, `access_key` and `PHPSESSID`.

## [1.0.0] - 2026-11-27

### Added

- Strict bounded RFC 3986 and WHATWG query-string parser.
- Strict percent-decoding and UTF-8 validation.
- HTTP Parameter Pollution duplicate policies and collision detection.
- Bracket, dot-path, array, and sparse-index defenses.
- Python dunder/private attribute and JavaScript prototype pollution detection.
- MongoDB/NoSQL operator key firewall.
- Typed schema validation for common scalar query types.
- Immutable typed audit results and stable machine-readable error codes.
- Canonical RFC 3986 serializer.
- Zero-dependency mapping, multidict, WSGI, and ASGI audit helper.
- Command line interface with audit, parse, sanitize, and check-params subcommands.
