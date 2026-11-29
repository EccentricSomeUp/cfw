<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0079: Phase 8 request pipeline helpers — security headers, error responses, request IDs

- Status: Accepted
- Date: 2026-11-29

## Context

The post-1.0 roadmap (Phase 8) calls for application-facing request
pipeline helpers: security-headers middleware, standard error
responses, request-ID/correlation hooks, and declarative validation
helpers. The 1.0 API freeze permits additive changes only, so each
helper must be opt-in and default-off. Validation helpers are the
largest item and need their own design pass (syntax-level checks vs.
a small rule DSL); this ADR scopes the other three and defers
validation to a follow-up ADR.

## Decision

### Security headers middleware

New module `cfw/security_headers.h` providing `cfw_sec_headers_t`, a
value-type configuration initialized by `cfw_sec_headers_init` and
installed as dispatch middleware via `cfw_sec_headers_middleware`
(same pattern as `cfw_static_serve`, ADR 0036).

- Every header is off unless explicitly configured: CSP,
  Referrer-Policy, Permissions-Policy, Strict-Transport-Security,
  X-Content-Type-Options (`nosniff`), and X-Frame-Options
  (`DENY`/`SAMEORIGIN`). There is no "recommended profile" preset —
  applications opt into exactly the headers they want.
- Values are validated at init against the HTTP field-name/field-value
  grammar (`private/http_fields.h`); invalid configuration fails init
  rather than producing malformed responses at request time.
- The middleware runs `next()` first, then appends headers on the way
  out, so error-mapped and handler responses are covered uniformly.
- A handler-supplied header of the same name always wins; the
  middleware never clobbers application output.
- Per-route opt-out uses a `cfw_sec_headers_skip_fn` callback
  evaluated per request (the route match, including `route_user`, is
  already populated when middleware runs). Documentation states that
  browser-oriented headers (CSP, HSTS, X-Frame-Options) do not apply
  indiscriminately to non-browser API responses.
- Header scratch exhaustion is non-fatal (matching the server's Date
  header behavior): the response proceeds without the header that
  did not fit.

### Standard error responses

New module `cfw/error_response.h` with two layers:

- `cfw_error_respond` / `cfw_error_respond_json` fill a `cfw_response_t`
  with a status and a generic, non-leaking body (the standard reason
  phrase as `text/plain`, or `{"status":N,"reason":"..."}` as
  `application/json`). Handlers call these instead of hand-rolling
  error bodies.
- `cfw_error_handler_text` / `cfw_error_handler_json` are ready-made
  `cfw_dispatch_error_fn` implementations for
  `cfw_dispatch_options_t.error_handler`, giving applications a
  consistent error surface (including route-miss 404/405) in one
  line of configuration.

Bodies never echo request data, internals, or exception text; the
reason phrase is the entire payload.

### Request-ID / correlation hooks

Dispatch gains opt-in correlation IDs, all fields appended per the
struct-extension convention:

- `cfw_dispatch_options_t` gains `request_id_header` (correlation
  header name; NULL selects `X-Request-Id` when the feature is
  enabled), `request_id_adopt`, `request_id_generate`, and
  `request_id_echo` flags. All zero/NULL is the default and changes
  nothing.
- `cfw_request_t` gains `request_id` (a `cfw_strview_t`, empty when
  disabled or unavailable) backed by an appended
  `request_id_storage` buffer for generated IDs. Handlers and
  middleware read it like any other request field.
- Resolution order: an adopted inbound header value (only when
  `request_id_adopt` is set and the value is nonempty, at most
  `CFW_REQUEST_ID_MAX` bytes, and consists solely of visible ASCII
  `0x21`–`0x7E` — anything else is rejected rather than echoed) wins;
  otherwise `request_id_generate` mints 16 random bytes rendered as
  32 lowercase hex chars via `cfw_random_bytes`; otherwise the field
  stays empty. Generation failure leaves the ID empty rather than
  failing the request.
- `request_id_echo` appends the ID as a response header after the
  chain completes (covering error-mapped responses too), unless the
  handler already set a header of that name.
- `cfw_dispatch_request_info_t` gains `request_id_buf` /
  `request_id_size`: an optional NUL-terminated copy-out so transports
  (notably `cfw_server_t`) can retain the ID beyond the dispatch call,
  where the request struct's storage is no longer valid.
- `cfw_request_record_t` (ADR 0055 audit hook) gains `request_id`, so
  the completion hook carries the same correlation ID handlers saw.

The ID is a correlation token, not a security credential: adoption is
restricted to a safe charset, generation uses the platform CSPRNG,
and documentation warns against using it for authorization.

## Alternatives considered

- **Middleware-only request IDs**: rejected — middleware has no
  per-request storage (middleware `user` is shared configuration), so
  a generated ID has nowhere to live. Dispatch owns a per-request
  stack frame, making it the right layer.
- **Transport-supplied IDs via `cfw_request_record_t`-style plumbing
  only**: rejected — it would not expose the ID to handlers, which is
  the primary consumer.
- **A validation-rule DSL now**: deferred — it deserves a dedicated
  ADR covering rule expressiveness, error reporting, and allocation
  strategy before any API is frozen.
- **JSON-only or text-only error helpers**: rejected — both are
  trivial once the fill-helper exists, and API applications
  overwhelmingly want JSON while browsers/tools accept text.

## Consequences

- All changes are additive: new module, appended struct fields, new
  functions. Default configurations are byte-for-byte unchanged.
- `cfw_request_t` grows by `CFW_REQUEST_ID_MAX` + a strview; it is
  stack-allocated inside dispatch, so the cost is per-request stack,
  not per-connection heap.
- Security headers are application-opt-in; the framework does not
  silently impose browser policy on API traffic.
- Audit consumers gain `record.request_id` (empty when the feature
  is off); existing record consumers are unaffected.
- Follow-ups: validation-helper ADR; optionally plumbing request IDs
  into structured log events beyond the completion hook.
