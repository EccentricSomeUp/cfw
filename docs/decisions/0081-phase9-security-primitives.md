<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0081: Application-facing security primitives

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 9 of `docs/roadmap.md` calls for "application-facing security
primitives": session/token issuance helpers built on `cfw_signed` +
`cfw_cookie`, a CSRF helper pairing the signed-token primitive with
documented cookie policies, and rate-limiting primitives with
documented per-instance vs shared-store semantics. Every application
currently re-implements the same session payload format, cookie
attribute policy, CSRF double-submit dance, and token-bucket table —
each a place where subtle mistakes (missing `Secure`, replayable
CSRF tokens, unbounded key tables) become vulnerabilities.

The framework already owns every primitive these helpers compose:
`cfw_signed_encode/decode` (ADR 0048), `cfw_cookie_parse` /
`cfw_cookie_serialize` (ADR 0045), `cfw_random_bytes`,
`cfw_time_wall_now`, and `cfw_codec` hex/base64url (ADRs 0047/0059).
The helpers are therefore thin, allocation-free-at-request-time
composition layers — consistent with the Phase 8 precedent (ADRs
0079/0080) that favors opt-in modules over new dispatch machinery.

## Decision

Three new opt-in modules, all additive public API, no changes to
existing modules' behavior.

### `cfw/session.h` — signed session tokens and cookie helpers

A session token is a `cfw_signed` envelope whose payload has a
canonical binary layout:

```
expires_unix : u64 big-endian   (absolute expiry, Unix seconds)
subject_len  : u16 big-endian   (0..1024)
subject      : subject_len bytes (application-defined opaque id)
```

- `cfw_session_encode(key, key_size, claims, out, cap, written)` —
  claims carry `expires_unix` and `subject`; rejects subject > 1024
  bytes (`CFW_ERROR_INVALID_ARGUMENT`). The 1024-byte cap keeps the
  rendered token (~1.4 KB worst case) inside the ~4 KB cookie-value
  limit browsers enforce.
- `cfw_session_decode(key, key_size, token, claims_out, now_unix)` —
  verifies the MAC, parses the payload, and rejects expired tokens.
  Malformed tokens, MAC mismatches, and expiry all return
  `CFW_ERROR_INVALID_ARGUMENT`, deliberately indistinguishable like
  `cfw_signed_decode`. `claims_out->subject` points into caller-
  provided storage (the decoded payload buffer the caller supplies).
- `cfw_session_id_generate(buf, cap)` — writes a fresh random
  128-bit session subject as 32 lowercase hex chars + NUL. This is
  the fixation-resistant issuance primitive: applications MUST
  generate a new subject on every authentication event (login,
  privilege change) rather than reusing a pre-auth subject.
- `cfw_session_cookie_set(opts, token, dst, cap, written)` —
  renders a `Set-Cookie` value via `cfw_cookie_serialize`. `opts`
  carries name, path, `max_age_seconds`, `secure`, `httponly`, and
  `samesite`. The module does not force `Secure`/`HttpOnly` — it is
  a serializer, not a policy engine — but the header docs state the
  recommended policy (`Secure` + `HttpOnly` + `SameSite=Lax`,
  `__Host-` prefix for path=/ secure origins).
- `cfw_session_cookie_clear(name, path, dst, cap, written)` —
  renders an expired (`Max-Age=0`) Set-Cookie for logout.
- `cfw_session_cookie_read(req, name, pairs, pair_cap, token_out,
  token_cap)` — extracts a named cookie's value from the request's
  Cookie header using caller-provided `cfw_cookie_pair_t` scratch;
  returns `CFW_ERROR_INVALID_ARGUMENT` when absent.

Rotation is application-driven and documented: decode the current
token, issue a new token with a fresh `cfw_session_id_generate`
subject and extended `expires_unix`, and `Set-Cookie` it. The module
provides no server-side session store — tokens are self-contained
and stateless; revocation before expiry requires an application
blocklist or short TTLs (documented consequence).

### `cfw/csrf.h` — synchronizer-pattern CSRF tokens

- `cfw_csrf_issue(key, key_size, context, now_unix, ttl_seconds,
  out, cap, written)` — issues a token = `cfw_signed` envelope over
  `{context_len u16, context bytes, nonce 16 bytes,
  issued_unix u64, expires_unix u64}`. `context` binds the token to
  a session subject (recommended) or client fingerprint; it may be
  empty for pre-auth forms. The nonce makes every issuance unique.
- `cfw_csrf_verify(key, key_size, cookie_token, header_token,
  context, now_unix)` — returns `CFW_OK` only when the cookie token
  decodes, is unexpired, its context matches, AND the header token
  is byte-identical to the cookie token (double-submit). Any
  mismatch returns `CFW_ERROR_INVALID_ARGUMENT`.
- `cfw_csrf_cookie(...)` — renders the token as a Set-Cookie with
  `SameSite=Lax` default and `Secure` recommended; the token is NOT
  `HttpOnly` by default so browser JS can read it into the
  `X-CSRF-Token` header (documented; apps may override).

The double-submit equality check plus context binding defeats
cookie-tossing from sibling subdomains and cross-site form posts;
`SameSite` remains defense-in-depth, not the sole control.

### `cfw/ratelimit.h` — in-memory token-bucket limiter

- `cfw_ratelimit_init(&rl, opts)` — allocates a fixed-size open-
  addressed table (`calloc`, freed by `cfw_ratelimit_destroy`).
  `opts` = `{capacity_entries, burst_tokens, refill_tokens_per_sec,
  max_key_size}`.
- `cfw_ratelimit_take(rl, key, now, retry_after_ms)` — token bucket
  per key: starts full at `burst_tokens`, refills at
  `refill_tokens_per_sec` up to burst. `now` is a caller-supplied
  monotonic `cfw_timepoint_t` (tests fabricate them directly; the
  struct is public). Returns `CFW_OK` and decrements when allowed;
  `CFW_ERROR_WOULDBLOCK`-style denial is reported via a dedicated
  result enum `cfw_ratelimit_result_t {ALLOWED, DENIED}` returned
  directly, with `retry_after_ms` (optional out) estimating the
  wait until one token accrues. Table-full eviction is
  least-recently-used; keys are bounded by `max_key_size` and the
  table is bounded by `capacity_entries` — memory use is fixed at
  init, so the limiter cannot be grown by an attacker spraying
  unique keys.
- Semantics are **per-instance**: each `cfw_ratelimit_t` (and each
  `SO_REUSEPORT` worker process) keeps an independent table. This is
  documented prominently; deployments needing a global limit must
  front the service with a shared store — out of scope, the module
  deliberately has no I/O.

## Alternatives considered

- **Session store / server-side sessions**: rejected — requires I/O,
  storage backends, and expiry sweeping; violates the dependency-
  free, allocation-bounded design center. Stateless signed tokens
  cover the common case; revocation is documented as an app concern.
- **JWE-style encrypted session payloads**: rejected — `cfw_signed`
  deliberately provides authenticity without confidentiality
  (ADR 0048); session subjects are identifiers, not secrets.
- **HMAC-only CSRF (no double-submit)**: rejected — a signed token in
  a cookie alone is not verified unless the client proves it can
  read the cookie; double-submit forces a readable channel.
- **Leaky-bucket / fixed-window counters**: rejected — token bucket
  gives smooth bursts and a natural `retry_after`; fixed windows
  allow 2× burst at boundaries.
- **Dynamic table growth**: rejected — unbounded memory under key
  spraying; fixed capacity + LRU is DoS-resistant by construction.

## Consequences

- Three new headers + sources + test suites; `cfw.h` umbrella grows.
- New public API surface → MINOR release (v1.3.0 candidate).
- Security review required per AGENTS.md: token formats are
  parser-adjacent (bounded binary decode), the rate-limit table is
  a fixed-memory structure under adversarial keys, and cookie
  attribute policy is security-relevant — all covered by the audit
  catalog items for parsers, bounds, and DoS resistance.
- No ABI break: all additions are new symbols; `CFW_ABI_VERSION`
  unchanged.
- Operators must read the per-instance rate-limit caveat before
  relying on it for abuse control at scale.
