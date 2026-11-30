<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0084: Declarative per-route body policy

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 12 of `docs/roadmap.md` lists "declarative per-route body-size
and content-type policy extending the phase-8 validation helpers" as a
candidate. ADR 0080 (`cfw/validate.h`) already provides
`CFW_VALIDATE_BODY_MAX` and `CFW_VALIDATE_CONTENT_TYPE` rules, but
they run inside handlers: every route that wants a body cap or a
media-type restriction must remember to call `cfw_validate_request`,
and a forgotten call silently accepts oversized or mistyped bodies.

The dispatch layer already owns per-route state: `cfw_route_binding_t`
(extended via `match.ex`) carries the handler and user pointer for
every route registered through `cfw_dispatch_add_route`. Policy is a
natural third field of that binding.

## Decision

1. **Policy type**: `cfw_route_policy_t` in `cfw/dispatch.h` —
   `max_body_bytes` (0 = unlimited) and an optional
   `content_types`/`content_type_count` allowlist. The type lives in
   dispatch.h rather than validate.h because validate.h already
   includes dispatch.h (request types); the reverse include would be
   circular. The policy is deliberately narrow: body size and media
   type only. Method restrictions are already expressed by the router;
   header/parameter rules remain handler-level `cfw_validate` calls.

2. **Registration**: `cfw_dispatch_add_route_policy()` — an additive
   sibling of `cfw_dispatch_add_route` taking an optional policy.
   `cfw_dispatch_add_route` is unchanged and equivalent to passing
   NULL. Policy strings are copied into dispatch arena storage at
   registration, so callers need not preserve them.

3. **Enforcement point**: inside `cfw_dispatch_chain_next`, after the
   middleware chain has run and immediately before the route handler.
   Rationale: middleware (rate limiting, security headers, logging)
   still observes and post-processes rejected requests — a 413/415
   response gets the same headers and audit trail as any other
   response, and middleware counters see the traffic. The policy gate
   therefore behaves like a mandatory first step of the handler, not
   a pre-chain filter.

4. **Semantics**:
   - `max_body_bytes`: rejects `req->body.size` above the limit with
     413 Payload Too Large via the dispatch error handler. The body
     is already fully buffered by the transport at dispatch time, so
     this is a per-route refinement of the transport-level cap, not a
     streaming defense; documentation says so.
   - `content_types`: enforced only when the request carries a body
     (`body.size > 0`) or declares a `Content-Type` header. A request
     with neither passes — bodyless GETs to a JSON route are not
     forced to send `Content-Type: application/json`. When enforced,
     the media essence (parameters stripped, OWS trimmed,
     case-insensitive) must equal an allowlist entry, else 415
     Unsupported Media Type. Essence extraction is the same logic as
     `CFW_VALIDATE_CONTENT_TYPE`, factored into a public
     `cfw_content_type_essence()` helper in `cfw/validate.h`.

5. **Error path**: violations go through `cfw_dispatch_fail` with the
   413/415 hint, so custom `error_handler`s see them exactly like
   handler-produced errors.

## Consequences

- Routes can declare body constraints once at registration; handlers
  no longer need boilerplate validation for the common cases.
- `cfw_route_binding_t` remains the single per-route extension point;
  its size grows but stays dispatch-internal (allocated via
  `sizeof(*binding)` in dispatch.c).
- Two new public symbols (`cfw_route_policy_t`,
  `cfw_dispatch_add_route_policy`) plus one additive helper
  (`cfw_content_type_essence`) — all additive, no ABI break.
- Policy does not cover streaming/chunked incremental enforcement;
  that remains a transport concern documented in operations docs.
