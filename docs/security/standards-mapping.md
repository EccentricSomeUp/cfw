<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit catalog mapping to OWASP ASVS 5.0.0

This document maps each audit in `docs/security/audit-catalog.md` to
requirements in **OWASP Application Security Verification Standard
5.0.0** (stable release, published 2025-05-30), per ADR 0083.

Requirement references use the `v5.0.0-N.N.N` format prescribed by
ASVS. The audit catalog remains the operative checklist; this mapping
exists so coverage can be compared against an external standard and so
reviewers can see which ASVS requirements the framework addresses
directly versus which are application-side responsibilities.

ASVS is written for web applications. `cfw` is a library, so the
mapping distinguishes three roles:

- **Enforced by cfw** — the framework implements and verifies the
  requirement itself (e.g., TLS version floors, bounded parsers).
- **Provided as a primitive** — cfw ships a building block the
  application uses to satisfy the requirement (e.g., `cfw_session`,
  `cfw_csrf`, `cfw_ratelimit`, `cfw_signed`).
- **Application responsibility** — cfw cannot enforce the requirement;
  it is listed for completeness and marked N/A for library audits.

## Mapping

### 1. Memory safety audit

| ASVS reference | Role |
|---|---|
| v5.0.0-1.4.1 memory-safe string/copy/pointer arithmetic | Enforced by cfw |
| v5.0.0-1.4.3 dynamically allocated memory released, no UAF | Enforced by cfw |
| v5.0.0-15.4.1 shared objects in multi-threaded code | Enforced by cfw |

C-specific concern with no single ASVS chapter; the catalog audit is
the primary checklist, ASVS V1.4/V15.4 anchor it externally.

### 2. Integer and bounds audit

| ASVS reference | Role |
|---|---|
| v5.0.0-1.4.2 sign/range/input validation against integer overflow | Enforced by cfw |
| v5.0.0-15.3.5 strict typing and equality checks | Enforced by cfw |

### 3. Parser and protocol audit

| ASVS reference | Role |
|---|---|
| v5.0.0-4.1.1 Content-Type matches body content | Enforced by cfw (HTTP/1.1 codec) |
| v5.0.0-4.1.4 only explicitly supported HTTP methods | Enforced by cfw (routing layer) |
| v5.0.0-4.2.1 consistent message-boundary determination (smuggling) | Enforced by cfw |
| v5.0.0-4.2.2 Content-Length consistent with body | Enforced by cfw |
| v5.0.0-4.4.2 WebSocket handshake Origin check | Provided as primitive — `cfw_ws_server` performs the upgrade; the Origin allowlist check is application policy |
| v5.0.0-12.2.1 TLS for all connectivity | Provided as primitive — `cfw_tls` (optional module); application must enable it |

### 4. API misuse audit

| ASVS reference | Role |
|---|---|
| v5.0.0-15.1.3 resource/time-consuming functionality documented | Enforced by cfw (documented limits: header/body caps, timeouts) |
| — | No other direct ASVS equivalent; ownership/lifetime rules are C-API-specific and covered by `docs/api-stability.md` plus the catalog audit itself |

### 5. Concurrency and cancellation audit

| ASVS reference | Role |
|---|---|
| v5.0.0-15.4.1 shared objects in multi-threaded code | Enforced by cfw |
| v5.0.0-15.4.2 resource state checks and dependent actions | Enforced by cfw |
| v5.0.0-15.4.3 consistent locking, no deadlock/starvation | Enforced by cfw |
| v5.0.0-15.4.4 resource-allocation policies, fair access | Enforced by cfw |

### 6. Denial-of-service audit

| ASVS reference | Role |
|---|---|
| v5.0.0-2.4.1 anti-automation controls against excessive calls | Provided as primitive — `cfw_ratelimit` |
| v5.0.0-2.4.2 realistic human timing on business flows | Application responsibility (framework cannot know business flows) |
| v5.0.0-13.1.2 documented concurrency limits per service | Application responsibility; cfw exposes connection/timeout knobs |
| v5.0.0-13.1.3 documented resource-management strategy | Application responsibility; `docs/operations.md` covers deployment guidance |
| v5.0.0-15.1.3 resource/time-consuming functionality documented | Enforced by cfw |

### 7. Platform portability audit

| ASVS reference | Role |
|---|---|
| — | **No ASVS equivalent.** ASVS does not cover OS portability, libc variance, or kernel API abstraction. This audit remains self-defined in the catalog. |

### 8. Cryptography and transport audit

| ASVS reference | Role |
|---|---|
| v5.0.0-11.2.1 industry-validated crypto implementations | Enforced by cfw — `cfw_signed`/TLS delegate primitives to platform CSPRNG and OpenSSL; no homegrown crypto |
| v5.0.0-11.2.3 minimum 128-bit security | Enforced by cfw (algorithm choices documented) |
| v5.0.0-11.2.4 constant-time cryptographic operations | Enforced by cfw where comparisons occur (`cfw_signed` verification) |
| v5.0.0-11.4.1 approved hash functions | Enforced by cfw |
| v5.0.0-11.5.1 non-guessable values from a CSPRNG | Enforced by cfw (`cfw_random`) |
| v5.0.0-12.1.1 only latest recommended TLS versions | Enforced by cfw — `cfw_tls` sets TLS 1.2+ floors |
| v5.0.0-12.1.2 only recommended cipher suites | Enforced by cfw — cipher configuration documented in `cfw_tls` |
| v5.0.0-12.3.2 TLS clients validate server certificates | Enforced by cfw — client TLS verifies by default |

### 9. Supply-chain and license audit

| ASVS reference | Role |
|---|---|
| v5.0.0-15.1.1 documented remediation time frames for 3rd-party components | Enforced by cfw — `SECURITY.md` supported-version policy |
| v5.0.0-15.1.2 SBOM inventory of third-party components | Enforced by cfw — `scripts/cfw-sbom.sh` + release artifact |
| v5.0.0-15.2.1 components within update/remediation windows | Enforced by cfw — optional OpenSSL dependency tracked; core is dependency-free |
| v5.0.0-15.2.4 third-party components from expected repositories | Enforced by cfw — no third-party runtime dependencies |

### 10. Documentation and ABI audit

| ASVS reference | Role |
|---|---|
| v5.0.0-13.4.2 debug modes disabled in production | Enforced by cfw — no debug mode in the library; documented in operations guide |
| v5.0.0-13.4.6 no detailed backend version disclosure | Enforced by cfw — server `Server` header policy documented |
| v5.0.0-16.5.1 generic message on unexpected/security-sensitive errors | Provided as primitive — `cfw_error_response` |
| v5.0.0-16.5.3 graceful secure failure | Enforced by cfw — fail-closed parser and error paths |
| v5.0.0-16.5.4 last-resort error handler | Application responsibility — `cfw_dispatch` error path is the integration point |

## ASVS chapters that are application-side responsibilities

The following ASVS 5.0.0 chapters are **not** library audit targets.
`cfw` ships primitives that help applications satisfy them, but
verification is the application's responsibility:

| Chapter | cfw primitive (if any) |
|---|---|
| V3 Web Frontend Security | `cfw_security_headers` middleware; `cfw_cookie` attribute helpers |
| V5 File Handling | `cfw_static` (path-escape safe file serving) |
| V6 Authentication | `cfw_signed`, `cfw_session` building blocks |
| V7 Session Management | `cfw_session` (signed tokens, expiry, cookie helpers) |
| V8 Authorization | — (application logic; `cfw_route` guards are the hook point) |
| V9 Self-contained Tokens | `cfw_signed`, `cfw_session` |
| V10 OAuth and OIDC | — |
| V14 Data Protection | — (application data-classification responsibility) |
| V16 Security Logging (app portions) | `cfw_audit` hook, `cfw_metrics`, `cfw_trace` |
| V17 WebRTC | — |

## Re-pinning policy

This mapping is pinned to ASVS 5.0.0. When a new ASVS stable release
ships, re-pin deliberately: review requirement renumbering, update the
table, and record the change in a new ADR. Do not silently track
"latest" — stable citations are the point of the exercise.
