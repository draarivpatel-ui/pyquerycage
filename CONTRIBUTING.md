# Contributing

Contributions are welcome. Please keep the project zero-dependency, standard-library-only, typed, and compatible with Python 3.9 through 3.13.

## Development setup

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 examples/basic_usage.py
PYTHONPATH=src python3 examples/framework_params.py
PYTHONPATH=src python3 examples/schema_and_sanitize.py
python3 scripts/check_dist.py dist
```

## Rules for changes

- Add regression tests for every security fix.
- Keep hostile input handling non-throwing in audit APIs.
- Keep stable `PYQUERYCAGE_*` error codes backward compatible.
- Do not log or include parameter values in findings.
- Do not add runtime dependencies.
- Preserve Python 3.9 compatibility.
- Keep generated build output out of commits.

## Security reports

Do not open public issues for suspected vulnerabilities. Follow `SECURITY.md`.
