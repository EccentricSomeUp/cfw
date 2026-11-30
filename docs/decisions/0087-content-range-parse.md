<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0087: Content-Range parsing for resumable uploads

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 12's HTTP/1.1 polish item includes "resumable/ranged uploads".
RFC 9110 defines `Content-Range` for requests as well as responses:
a client resuming an upload sends
`Content-Range: bytes <first>-<last>/<complete-length>` (or `/*` when
the total is unknown), and the server answers 308 (resume offset),
201/204 (chunk stored), or 416. The framework already streams request
bodies through `upload_begin`/`upload_write`/`upload_end` (ADR 0033)
and emits `Content-Range` on static-file 206/416 responses — but no
public parser exists for the *request* direction, so every app
implementing resumable uploads would hand-roll the same syntax check.

## Decision

1. **`cfw_http_content_range_parse`** in `cfw/http.h`/`http.c`:
   parses a `Content-Range` field value into a
   `cfw_content_range_t`:
   - `bytes <first>-<last>/<complete-length>` → range form;
   - `bytes <first>-<last>/*` → range form, `has_complete = 0`;
   - `bytes */<complete-length>` → unsatisfied form
     (`unsatisfied = 1`, start/end meaningless);
   - any other unit or malformed syntax →
     `CFW_ERROR_INVALID_ARGUMENT`.
   Numbers are canonical decimals (digits only, no sign, no leading
   zeros beyond a single `0`, no overflow); `first > last` is
   rejected. Semantic checks that depend on resource state (e.g.
   `last >= complete`) are left to the application.

2. **Syntax only, no policy.** The helper validates shape, not
   resumability semantics — deciding 308 vs 201 vs 416 is app logic,
   documented in `docs/operations.md` alongside the existing upload
   hooks.

3. **Connection-coalescing groundwork stays deferred.** It has no
   meaning outside HTTP/2 and is better designed inside the HTTP/2
   ADR rather than as speculative HTTP/1.1 code.

## Consequences

- Apps get a tested, bounded parser instead of per-app regex/atoi.
- Two new public symbols (struct + function), purely additive.
- Audits: integer/bounds (audit 2 — u64 parsing, overflow),
  API misuse (audit 4 — strict contract).
