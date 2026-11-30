<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0116: Kernel splice for static bodies — formal descope

- Status: accepted (descope)
- Date: 2026-11-30

## Context

Phase 13's zero-copy static-file item asked for sendfile/splice paths
"inside the existing stream-slot model" and is marked met for
sendfile (ADR 0090 cleartext, ADR 0105 kTLS-offloaded TLS), with
kernel splice explicitly noted as unimplemented. Phase 14 asks
whether the remaining splice gap justifies implementation or should
be recorded as a decision.

## Decision

`cfw` will not implement `splice(2)`/`vmsplice(2)`-based body
delivery. The sendfile path already provides the zero-copy property
that matters — file pages move kernel-to-socket without a userspace
copy — on every platform `cfw` supports that offers an equivalent
(`sendfile`, `TransmitFile`, `cfw_tls_sendfile` under kTLS).

Rationale:

- `splice()`'s advantage over `sendfile()` is pipe-to-pipe or
  socket-to-socket copying; for file-to-socket responses it offers
  no benefit over sendfile, which all target platforms already
  abstract.
- splice requires a pipe intermediary on some paths, adding a
  descriptor, a pollable endpoint, and a second flow-control
  domain — real complexity inside the stream-slot model for zero
  measured gain.
- kTLS-offloaded sendfile (ADR 0105) already removes the remaining
  per-byte TLS cost; splice cannot offload TLS anyway.

## Consequences

- Phase 13/14 item closed by decision; the sendfile implementation
  stands as the complete zero-copy answer.
- If a future workload genuinely needs socket-to-socket zero-copy
  (for example L4 proxy fast paths), the `cfw_proxy` splice loop —
  not the static-file path — is where such work would belong, under
  its own ADR.
- No API or ABI change.
