<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0119: Dynamic response compression via optional zlib

- Status: Accepted (implemented)
- Date: 2026-11-30

## Context

Phase 12 shipped precompressed static assets (ADR 0085) and Phase 14
lists "dynamic response compression backend" as the remaining open
item, explicitly requiring an ADR on dependency policy: an approved
zlib-equivalent versus an in-tree deflate implementation.

Dynamic responses — JSON APIs, rendered templates, proxied content —
currently go out identity-encoded. Compression is the single largest
remaining wire-size win for typical `cfw` deployments, and every
comparable server (nginx, h2o, Caddy) ships it.

## Decision

Add dynamic response compression as an **optional** module gated on
`CFW_ENABLE_ZLIB`, mirroring the `CFW_ENABLE_TLS`/OpenSSL precedent
(ADR 0057):

- **Dependency:** zlib (zlib license — permissive, GPL-compatible,
  already ubiquitous; system package on every supported platform).
  `find_package(ZLIB)` at configure time; `CFW_HAVE_ZLIB` gates the
  code exactly like `CFW_HAVE_TLS`. The default build remains
  dependency-free.
- **Scope:** non-streaming, non-file response bodies produced by the
  dispatch pipeline. Static files keep using the ADR 0085
  precompressed path (strictly better — no CPU cost). Streaming
  responses, `cfw_file_body_t` sendfile bodies, WebSocket upgrades,
  and responses that already carry `Content-Encoding` are excluded.
- **Negotiation:** `Accept-Encoding` parsed once per request; `gzip`
  only in v1 (deflate wire format is a historical mistake — see
  RFC 9110 §8.4.1.3). `Vary: Accept-Encoding` always emitted when
  compression is possible.
- **Threshold:** compress only bodies ≥ a configurable minimum
  (default ~1 KiB); smaller bodies go out identity — CPU cost exceeds
  benefit and BREACH-style oracle risk rises for tiny responses.
- **API shape:** server-level opt-in
  (`cfw_server_options_t` compression fields), not per-route, to keep
  the surface small; applications needing finer control can compress
  in-handler today.

## Alternatives considered

- **In-tree DEFLATE implementation.** Rejected: ~1.5k lines of
  subtle bit-level code needing its own audit surface and constant
  maintenance; zlib is the reviewed, ubiquitous implementation.
  Revisit only if the dependency policy itself changes.
- **zlib-ng / libdeflate.** Rejected for v1: zlib-ng is a drop-in but
  younger; libdeflate is faster but less universal. Either could be a
  later swap behind the same `CFW_HAVE_*` seam if benchmarks demand.
- **No dynamic compression (status quo).** Viable but leaves the
  largest wire-size lever unused; precompressed assets do not cover
  API traffic.

## Security and audit notes

- Response-side compression only; no request-body decompression, so
  no zip-bomb surface.
- BREACH/CRIME-class oracle risk exists whenever compressed responses
  reflect secrets and attacker input — documented as application
  responsibility (same caveat nginx carries); the minimum-size
  threshold and opt-in default-off posture mitigate.
- CPU DoS: compression work is proportional to response size and
  bounded by existing body caps; per-connection output limits already
  apply.
- Applicable audits: denial-of-service resistance, integer/bounds in
  the streaming deflate loop, API misuse (option validation),
  license/supply-chain (zlib license review recorded here).

## Consequences

- Implemented: `cfw_server_options_t.compress_gzip` /
  `compress_min_size` (and the matching `cfw_http2_app_options_t`
  fields for standalone use) opt in per server; `CFW_ENABLE_ZLIB`
  preset and `debug-zlib` build preset added; negotiation, threshold,
  and exclusion rules covered by `test_compress` unit tests plus
  end-to-end `server_compress_*` cases over HTTP/1.1 and HTTP/2.
  Response header names are emitted lowercase so the same response
  is valid on both protocols.
- The precompressed path (ADR 0085) is unchanged and remains the
  right choice for static assets; dynamic compression covers
  dispatch-produced bodies only.
