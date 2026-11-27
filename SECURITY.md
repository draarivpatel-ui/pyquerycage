# Security policy

## Supported versions

Security fixes are applied to the latest public `main` branch and the latest published minor release. Older release lines are not maintained unless a release note explicitly says otherwise.

| Version | Supported |
| --- | --- |
| 1.x current minor | yes |
| Older minors | no |

## Reporting a vulnerability

Report suspected vulnerabilities privately through the private security advisory for this repository:

https://github.com/draarivpatel-ui/pyquerycage/security/advisories/new

Do not open a public issue for an unpatched vulnerability. Include the affected version, the Python version and operating system, a minimal input or reproduction, the expected behavior, the observed behavior, and a short assessment of security impact and preconditions.

Do not include real credentials, tokens, cookies, private keys, session data, production data, personal data, private infrastructure addresses, or real incident data in a report. Use synthetic examples and redact secrets, account names, hostnames, and exact secret values.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions, and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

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
