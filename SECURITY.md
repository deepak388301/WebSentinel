# Security Policy

WebSentinel is a security tool, so we take reports about WebSentinel itself
seriously. Please follow the process below rather than opening a public issue.

## Supported Versions

| Version | Supported |
|---------|-----------|
| `main`  | ✅        |
| < 1.0   | ❌ (pre-release) |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security bugs.**

Use the repository's **Security → Advisories → Report a vulnerability**
flow to send a private report when GitHub private vulnerability reporting
is enabled. If that option is unavailable, use the maintainer contact
listed on the repository owner's GitHub profile. Do not include production
secrets or unrelated users' personal data.

Include, if possible:
- A description of the vulnerability and its impact
- Steps to reproduce (a minimal proof of concept is ideal)
- The affected version / commit hash
- Any suggested remediation

We aim to:
- **Acknowledge** your report within **72 hours**
- **Triage** and confirm/deny within **7 days**
- **Fix** confirmed issues within **30 days** (severity-dependent)
- **Credit** you in the release notes (unless you prefer otherwise)

## Scope

**In scope:** WebSentinel's own request handling and forwarding, detector
behavior, dashboard/API authentication and authorization, CSRF handling,
target and settings management, configuration, migrations, and the ML
corpus/feature pipeline.

**Out of scope:** vulnerabilities in an upstream application protected by
WebSentinel; attacks against deployments or data that you do not own or have
permission to test; social engineering, physical access, and attacks that
require an already-compromised host.

The detectors are heuristic and do not claim complete coverage of web
attacks. A missing detector for an unsupported attack class is not, by itself,
a vulnerability. However, a bypass that defeats a protection explicitly
claimed by the project, an authentication/authorization flaw, unsafe request
handling, or a crash from an in-scope request should still be reported.
Rate-limit evasion by rotating source IPs is an accepted architectural
limitation; resource-exhaustion issues within documented request limits are
not automatically out of scope.

See the [threat model](./docs/threat-model.md) for assumptions and residual
risks.

## Safe Harbour

Please test only on your own deployment or with explicit authorization.
Act in good faith, avoid accessing other users' data, and avoid destructive
or high-volume testing that could disrupt a shared service. Coordinate
disclosure with maintainers before publishing details.

## Recognition

Reporters of valid, in-scope vulnerabilities will be credited in the
release notes unless they ask to remain anonymous.
