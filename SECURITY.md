# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Use GitHub private vulnerability reporting for the repository:

https://github.com/draarivpatel-ui/pyquerycage/security/advisories/new

Include a minimal reproduction, the affected version, the security impact, and whether the input is a raw query string, a framework mapping, or a serialized output value. Do not include real credentials, production data, or personal information.

## Supported versions

Security fixes are applied to the latest published release line.

## Scope

In scope:

- bypasses of percent-decoding, Unicode, or malformed key validation
- duplicate key, case collision, or scalar/array confusion bypasses
- prototype, attribute, dot-path, or NoSQL operator key bypasses
- memory or CPU behavior disproportionate to the configured byte and parameter bounds
- canonical serialization that emits unsafe or ambiguous output

Out of scope:

- applications explicitly disabling protective policy switches
- vulnerabilities in frameworks that consume data after pyquerycage accepts it
- denial of service attacks that require input already far beyond the configured bounds

## Response expectations

Reports are triaged as quickly as possible. A coordinated disclosure timeline is preferred when a fix requires API or behavior changes.
