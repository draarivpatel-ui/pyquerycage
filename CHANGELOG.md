# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Fixed

- WSGI `QUERY_STRING` is read as PEP 3333 latin-1 transport bytes, so raw UTF-8 in the query decodes as it does in Django and Werkzeug.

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
