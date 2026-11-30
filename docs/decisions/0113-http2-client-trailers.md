<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0113: HTTP/2 client response trailers

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0111 phase B delivered the multiplexed asynchronous HTTP/2 client
and explicitly deferred response trailers. The connection layer already
emits a second HEADERS event for a trailer block, but the high-level
client discarded it, losing metadata that applications may need for
checksums, request identifiers, or upstream completion signals.

## Decision

`cfw_http2_client_result_t` gains additive `trailers` and
`trailer_count` fields. When a stream receives a second HEADERS block,
the client validates it against the same `max_head_size` bound as the
response head, stores only regular fields (pseudo-headers are skipped),
and replaces the no-longer-needed response-head storage with the
trailer storage before invoking the completion callback. The result's
`headers`/`header_count` remain the response head; `trailers`/
`trailer_count` are zero when no trailer block arrived. All views remain
valid only for the duration of `done`.

A second HEADERS block after trailers, or a trailer block before the
response head, is rejected as a protocol error. Trailer delivery does
not change body sink, body accumulation, deadlines, flow control, or
connection reuse semantics.

## Consequences

- Applications can consume RFC 9113 response trailers without polling
  raw connection events.
- Memory remains bounded by `max_head_size`; trailers do not accumulate
  beyond the existing per-stream header storage.
- The public change is additive to an existing result struct. Because
  `sizeof(cfw_http2_client_result_t)` changes, this follows the
  project's append-only/minor-release ABI rule and should ship in the
  next minor release, not a patch release.
- Server-side HTTP/2 trailer production and proxy translation remain
  separate work; this ADR covers only client consumption.
- Audits: parser/state-machine correctness (audit 3/8), bounded memory
  handling (audit 1), protocol misuse handling (audit 5), and
  denial-of-service resistance via oversized or repeated trailer
  blocks (audit 9).
