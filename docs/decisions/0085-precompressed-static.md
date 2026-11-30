<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0085: Precompressed static assets

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 12 lists response compression, starting with the cheap, safe
path: serving precompressed `.br`/`.gz` variants of static files
negotiated via `Accept-Encoding`. Dynamic compression (zlib or
equivalent) is explicitly a separate optional-dependency decision and
is out of scope.

`cfw_static` (ADR 0036/0039/0040) already streams files with full
conditional-request and Range support. Serving a compressed variant
is, per RFC 9110, serving a *different representation* of the same
resource: it gets its own entity-tag (derived from the variant file's
own mtime+size, which the existing machinery produces for free), its
own byte ranges, and requires `Content-Encoding` plus `Vary:
Accept-Encoding` on responses.

## Decision

1. **Opt-in option**: `cfw_static_options_t.precompressed` (int,
   appended per the struct-extension convention; `cfw_static_mount_t`
   gains a matching field). Default 0 = current behavior, byte-for-byte.

2. **Variant selection**: for GET/HEAD requests that reach the file
   stage, when the option is enabled the mount parses the request's
   `Accept-Encoding` header and walks a fixed server-preference list —
   `br` then `gzip`. For each acceptable encoding it attempts
   `cfw_file_open_confined` on `<rel>.<enc>`; the first that opens is
   served. If none opens, the identity file is served exactly as
   today. Server preference order (rather than client q-value
   weighting) keeps the parser small; q-values are honored only as
   accept/reject (`q=0` excludes), which covers real clients.

3. **Representation correctness**:
   - `Content-Type` is computed from the *original* path (the variant
     suffix is never visible to the MIME table), so `app.js.br` still
     yields `text/javascript`.
   - `Content-Encoding: br|gzip` is added to every response carrying
     the variant (200, 206, 304, 416).
   - `Vary: Accept-Encoding` is added to every validator-carrying
     response — compressed *and* identity — whenever the option is
     enabled, so shared caches never serve a br variant to a client
     that didn't ask for it (and vice versa).
   - ETag, Last-Modified, Accept-Ranges, and Range/If-Range operate on
     the variant file unchanged: ranges over encoded bytes are the
     correct RFC 9110 semantics for the selected representation.

4. **Failure semantics**: a failed variant open is not an error — it
   falls through to the next candidate and ultimately to the identity
   file, whose open failure keeps the existing 404/403 mapping. A
   variant path that would exceed the path buffer is skipped, never
   truncated.

5. **Accept-Encoding parsing**: a small dedicated parser in
   `static.c` — comma-separated tokens, OWS-trimmed, case-insensitive;
   `;q=` parameters reduce to accept/reject (all-zero q = reject);
   `*` matches any encoding not explicitly listed; a missing header
   means identity only. `identity;q=0` is not enforced — identity is
   always served as the fallback, matching the "cheap, safe path"
   scope; documented as a known limitation.

## Consequences

- Deployments serving precompressed assets get correct encoded
  responses with no runtime compression cost and no new dependency.
- Variant files are ordinary files in the document root — no manifest,
  no build integration required; operators drop `foo.js.br` next to
  `foo.js`.
- Two new public struct fields (options + mount) and zero new
  functions; all additive.
- Audits: parser/protocol (audit 3 — Accept-Encoding parsing,
  representation selection), API misuse (audit 4 — option semantics),
  DoS (audit 6 — bounded header parse, no allocation).
