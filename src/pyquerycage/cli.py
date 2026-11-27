"""Command line interface for pyquerycage."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, List, Optional, Tuple

from . import __version__
from ._text import neutralize_terminal
from .core import audit_params, audit_query, sanitize_query
from .errors import ERROR_CODES, QueryCageError
from .policy import normalize_policy

_POLICIES = ("strict", "rest-api", "search", "oauth-callback")


def _json_print(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n")


def _error_payload(code: str, message: str) -> dict:
    return {"ok": False, "error": {"code": code, "message": message}}


def _print_error(code: str, message: str, json_mode: bool = False) -> None:
    if json_mode:
        _json_print(_error_payload(code, message))
    else:
        sys.stderr.write(neutralize_terminal(code + ": " + message) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyquerycage",
        description="Audit, parse, sanitize, and canonically serialize URL query strings safely.",
    )
    parser.add_argument("--version", action="version", version="pyquerycage " + __version__)
    subparsers = parser.add_subparsers(dest="command")

    def add_common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--policy", default="strict", choices=_POLICIES, help="policy preset")
        sub.add_argument("--strict", action="store_true", help="force the strict policy")
        sub.add_argument("--json", action="store_true", help="write machine readable JSON")
        sub.add_argument("--schema", help="typed schema as a JSON object")

    audit = subparsers.add_parser("audit", help="audit one raw query string")
    audit.add_argument("input", nargs="?", help="query string, or stdin when omitted")
    add_common(audit)

    parse = subparsers.add_parser("parse", help="strictly parse one raw query string")
    parse.add_argument("input", nargs="?", help="query string, or stdin when omitted")
    add_common(parse)

    sanitize = subparsers.add_parser("sanitize", help="remove implicated parameters and emit canonical form")
    sanitize.add_argument("input", nargs="?", help="query string, or stdin when omitted")
    add_common(sanitize)

    check = subparsers.add_parser("check-params", help="audit a JSON object as an already parsed parameter mapping")
    check.add_argument("input", nargs="?", help="JSON object, or stdin when omitted")
    add_common(check)
    return parser


def _resolve_policy(args: Any):
    return normalize_policy("strict" if getattr(args, "strict", False) else args.policy)


def _read_input(args: Any, policy: Any) -> Tuple[Optional[bytes], Optional[str]]:
    if getattr(args, "input", None) is not None:
        return args.input.encode("utf-8", "surrogatepass"), None
    data = sys.stdin.buffer.read(policy.max_bytes + 2)
    if data.endswith(b"\n"):
        data = data[:-1]
        if data.endswith(b"\r"):
            data = data[:-1]
    if len(data) > policy.max_bytes:
        return None, "stdin exceeds the configured maximum query byte length"
    return data, None


def _load_schema(args: Any) -> Any:
    text = getattr(args, "schema", None)
    if text is None:
        return None
    try:
        value = json.loads(text)
    except (TypeError, ValueError) as error:
        raise QueryCageError(ERROR_CODES["CLI_USAGE"], "--schema must be valid JSON") from error
    if not isinstance(value, dict):
        raise QueryCageError(ERROR_CODES["CLI_USAGE"], "--schema must decode to a JSON object")
    return value


def _print_audit_human(result: Any) -> None:
    sys.stdout.write("safe=" + ("true" if result.ok else "false") + "\n")
    for finding in result.findings:
        parts = [finding.code, finding.severity, finding.message]
        if finding.param is not None:
            parts.append("param=" + finding.param)
        sys.stdout.write(neutralize_terminal("\t".join(parts)) + "\n")


def _emit_result(result: Any, json_mode: bool) -> None:
    if json_mode:
        _json_print(result.to_dict())
    else:
        _print_audit_human(result)


def _emit_params(result: Any, json_mode: bool) -> None:
    if json_mode:
        _json_print({"ok": True, "params": result.to_dict()["params"], "canonical_query": result.canonical_query})
    else:
        sys.stdout.write(neutralize_terminal(result.canonical_query) + "\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        sys.stderr.write("usage error: a command is required\n")
        return 2
    try:
        policy = _resolve_policy(args)
        schema = _load_schema(args)
        raw, input_error = _read_input(args, policy)
        if input_error is not None or raw is None:
            _print_error(ERROR_CODES["INPUT_TOO_LARGE"], input_error or "input could not be read", args.json)
            return 2

        if args.command == "check-params":
            try:
                decoded = json.loads(raw.decode("utf-8", "strict"))
            except (UnicodeDecodeError, ValueError, TypeError):
                _print_error(ERROR_CODES["CLI_USAGE"], "check-params input must be valid UTF-8 JSON", args.json)
                return 2
            if not isinstance(decoded, (dict, list)):
                _print_error(ERROR_CODES["CLI_USAGE"], "check-params input must be a JSON object or pair array", args.json)
                return 2
            result = audit_params(decoded, policy=policy, schema=schema)
            _emit_result(result, args.json)
            return 0 if result.ok else 1

        if args.command == "audit":
            result = audit_query(raw, policy=policy, schema=schema)
            _emit_result(result, args.json)
            return 0 if result.ok else 1

        if args.command == "parse":
            result = audit_query(raw, policy=policy, schema=schema)
            if result.ok:
                _emit_params(result, args.json)
                return 0
            _emit_result(result, args.json)
            return 1

        if args.command == "sanitize":
            result = sanitize_query(raw, policy=policy, schema=schema)
            if args.json:
                _json_print(result.to_dict())
            else:
                sys.stdout.write(neutralize_terminal(result.canonical_query) + "\n")
            return 1 if result.changed or result.removed_params else 0
    except QueryCageError as error:
        _print_error(error.code, error.detail, getattr(args, "json", False))
        return 2
    except BrokenPipeError:
        return 0
    except Exception as error:
        _print_error(ERROR_CODES["CLI_USAGE"], "unexpected CLI failure: " + type(error).__name__, getattr(args, "json", False))
        return 2
    sys.stderr.write("usage error: unknown command\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
