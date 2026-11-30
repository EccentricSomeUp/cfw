<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Security policy

`cfw` treats security as its highest-priority requirement. Security reports
should include enough detail to reproduce and assess the issue without exposing
unnecessary sensitive information.

## Reporting a vulnerability

Preferred: GitHub Private Vulnerability Reporting is enabled for this
repository (Security tab → "Report a vulnerability").

If private reporting is unavailable, contact the repository owner through the
channel associated with the repository and request a private security
conversation. Do not publish exploit details, proof-of-concept code, or
vulnerability analysis in public issues or pull requests before a fix or
coordination plan exists.

Reports should include, when possible:

- Affected version, commit, platform, and build configuration
- Minimal reproduction steps or proof of concept
- Expected and observed behavior
- Impact assessment, including attacker-controlled inputs and trust boundaries
- Any relevant logs or sanitizer output

You can expect an acknowledgement within 7 days. We aim to complete
assessment and provide a remediation plan or documented risk-acceptance
decision within 30 days for confirmed issues.

## Scope

Security review covers all public APIs, internal memory management, parsers,
protocol state machines, platform abstraction layers, build configuration,
dependencies, and release artifacts. In particular, in scope are
memory-safety and parser bugs in `src/cfw/`, TLS transport issues,
request-smuggling/desynchronization vectors in the HTTP/1.1 implementation,
and vulnerabilities in the WebSocket codec. Out of scope: issues in
application code built on the framework, and findings in third-party
dependencies — the core library is dependency-free; when the optional TLS
module is enabled, OpenSSL/LibreSSL issues should be reported upstream.

## Supported versions

`cfw` follows semantic versioning (`docs/process/versioning.md`).
Security fixes are released for:

- the latest minor release line (e.g. `1.2.x` while `1.3.0` is current),
  and
- the previous minor release line for 6 months after a new minor ships,
  to give deployments a migration window.

Older releases receive no fixes; upgrade instead. `0.x` releases predate the
API/ABI freeze and are unsupported. Public API and ABI compatibility is
governed by `docs/api-stability.md`; the guarantees begin with the `1.0.0`
release.

## Disclosure

Vulnerability details will be handled privately until a fix is available or a
coordinated disclosure date is agreed with the reporter. Credit will be given to
reporters unless they prefer otherwise.

The audit goals this policy is verified against live in
`docs/security/audit-catalog.md`; the external-standard mapping is in
`docs/security/standards-mapping.md` (ADR 0083).
