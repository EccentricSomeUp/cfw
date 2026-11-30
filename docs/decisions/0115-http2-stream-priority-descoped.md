<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0115: HTTP/2 stream priority — formal descope

- Status: accepted (descope)
- Date: 2026-11-30

## Context

Phase 12 deferred HTTP/2 stream priority to a later ADR. RFC 9113
§5.3 deprecates the RFC 7540 priority signaling (PRIORITY frames and
the priority fields in HEADERS): endpoints must treat them as no-ops,
and RFC 9218 "Extensible Prioritization Scheme for HTTP" replaces the
mechanism with the `Priority` header field plus scheduling hints.

## Decision

`cfw` will not implement RFC 7540 stream prioritization. The existing
behavior is already compliant: PRIORITY frames are ignored per
RFC 9113 deprecation (ADR 0111 §4), and the server conn's scheduler is
strictly FIFO within the flow-control window.

Rationale:

- Implementing a deprecated signaling scheme would add scheduler
  complexity for a mechanism the RFCs tell implementers to ignore.
- RFC 9218 urgency/density hints are a scheduling *preference*, not a
  correctness requirement; a future ADR could add header parsing and
  weighted scheduling if profiling shows head-of-line blocking matters
  in practice.
- The current design already multiplexes fairly enough for the
  framework's target workloads; premature scheduling policy would be
  application policy leaking into the core — against the "secure core,
  optional breadth" rule.

## Consequences

- Phase 14 item closed by decision rather than implementation.
- PRIORITY frames and priority header fields remain accepted-and-
  ignored, matching RFC 9113 MUST-level interoperability requirements.
- No API or ABI change.
