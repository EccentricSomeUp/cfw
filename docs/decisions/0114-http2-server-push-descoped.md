<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0114: HTTP/2 server push — formal descope

- Status: accepted (descope)
- Date: 2026-11-30

## Context

Phase 12 shipped HTTP/2 server support (ADR 0089) and deferred server
push to a later ADR. RFC 9113 §8.4 deprecates push: browsers removed
support, intermediaries strip it inconsistently, and the recommended
replacement for the latency use case is `103 Early Hints` plus
preload/resource hints, which `cfw` can already express through its
normal response pipeline.

## Decision

`cfw` will not implement HTTP/2 server push. PUSH_PROMISE frames
remain handled defensively: the server conn treats a client-sent
PUSH_PROMISE as a connection error (clients must not send it), and
the client conn already rejects inbound PUSH_PROMISE because it
advertises `SETTINGS_ENABLE_PUSH=0` (ADR 0111).

Rationale:

- The protocol itself deprecates the mechanism; implementing it would
  invest in a feature the ecosystem is abandoning.
- `103 Early Hints` covers the legitimate preload use case with no new
  state machine: handlers can emit interim responses through the
  existing dispatch pipeline in a follow-up if demand appears.
- Push adds significant complexity — promised-stream lifecycle,
  cancellation races, cache-key validation — for a feature with no
  remaining mainstream consumers.

## Consequences

- Phase 14 item closed by decision rather than implementation.
- If a concrete deployment need for server-initiated streams emerges,
  a new ADR may revisit this; the frame codec already parses
  PUSH_PROMISE-shaped frames, so the cost is in stream lifecycle,
  not parsing.
- No API or ABI change.
