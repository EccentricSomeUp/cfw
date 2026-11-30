<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0109: h2c HTTP/1.1 Upgrade

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0089 shipped server-side HTTP/2 in phases and explicitly deferred
the cleartext `Upgrade: h2c` mechanism (RFC 7540 §3.2 / RFC 9113 §3.2),
landing only prior-knowledge detection of the `PRI * HTTP/2.0`
preface. That leaves browsers and intermediaries that only speak h2c
through the HTTP/1.1 upgrade path unserved. RFC 9113 §3.1 has since
deprecated the `h2c` and `HTTP2-Settings` tokens — the mechanism was
never widely deployed — but prior-knowledge h2c remains common, so the
server implements the upgrade for interoperability at low cost.

The upgrade is not a normal dispatch response: the server must answer
`101 Switching Protocols`, preserve the HTTP/1.1 request as stream 1,
apply the `HTTP2-Settings` payload as the peer's initial SETTINGS, and
then continue the same connection as HTTP/2. It therefore belongs in
the server's protocol-transition layer, not in the application upgrade
hook (ADR 0034), which hands a raw fd to application code.

## Decision

1. **Server-managed transition.** When `options.http2` is enabled, the
   HTTP/1.1 reader validates an upgrade candidate at HEAD time and marks
   the connection. At MESSAGE_DONE the server queues a literal
   `HTTP/1.1 101 Switching Protocols` response (`Connection: Upgrade`,
   `Upgrade: h2c`) and drains it through the normal HTTP/1 output path.
   Only after the 101 has fully drained does the fd move to
   `cfw_http2_app`; POLLIN is masked during the drain so no HTTP/2
   preface bytes are fed to the HTTP/1 reader.

2. **Strict candidate rules.** The request must be HTTP/1.1, carry
   exactly one `Upgrade` field containing the `h2c` token, `Connection`
   tokens for both `Upgrade` and `HTTP2-Settings`, and exactly one
   `HTTP2-Settings` field. TLS connections are excluded (ALPN selects
   `h2` instead). A request body is permitted only when the HTTP/1.1
   reader fully buffers it before MESSAGE_DONE — i.e. when the
   server's `upload_begin` hook is unset; the buffered body becomes
   stream-1 DATA on adoption (chunked bodies get an injected
   `Content-Length`, matching the HPACK path). Upload-backed bodies
   and malformed candidates fall back to ordinary HTTP/1.1 dispatch;
   they are never partially upgraded.

3. **HTTP2-Settings handling.** The header value is base64url-decoded
   (unpadded or canonically padded) into a per-connection buffer and
   range-checked before the 101 is queued, so a bad value cannot fail
   after the protocol switch. The decoded payload is passed through the
   new `cfw_http2_conn_options_t.upgrade_settings` /
   `upgrade_settings_size` fields and applied with the same
   INITIAL_WINDOW_SIZE delta rules as a SETTINGS frame. No SETTINGS ACK
   is emitted for it; the client's preface SETTINGS is still
   acknowledged normally.

4. **Stream-1 adoption.** New `cfw_http2_conn_adopt_upgrade` creates
   stream 1 already half-closed (remote) and records it as the highest
   client stream id, preserving RFC stream-id ordering. New
   `cfw_http2_app_adopt_upgrade` synthesizes the same internal request
   view the HPACK path produces — pseudo-fields become method/target,
   hop-by-hop fields and the consumed `HTTP2-Settings` are stripped,
   `Content-Length` is injected when needed — then dispatches through
   `cfw_dispatch_request_ex2`. The h2 audit record reports protocol
   `"h2"` and version 2.0 like any other h2 stream.

5. **Pipelined-bytes rule.** If the HTTP/1 reader already buffered bytes
   past the upgrade request, the client did not wait for the 101 (or
   pipelined another HTTP/1.1 request). The server declines the upgrade
   and dispatches the request as HTTP/1.1 rather than guessing at the
   buffered bytes.

## Consequences

- Cleartext HTTP/2 now supports both prior-knowledge and RFC 7540 §3.2
  upgrade; `include/cfw/server.h` no longer describes Upgrade as
  unsupported.
- The app `upgrade` hook remains HTTP/1.x-only for non-h2c protocols;
  `Upgrade: h2c` is claimed by the server when `http2` is enabled and
  never reaches application upgrade code.
- `cfw_http2_conn_options_t` gains two fields appended at the end of
  the struct (the permitted minor-release option-struct append; `sizeof`
  is ABI-visible for stack-allocated users). The server always
  overrides them: `cfw_server_conn_start_h2` clears them for
  prior-knowledge/TLS paths, and the h2c path supplies the decoded
  payload only for the upgrade connection.
- Deferred still: server push and any client-side h2c support. The
  RFC 7540 §3.2 mechanism itself is deprecated by RFC 9113 §3.1; this
  implementation exists for interoperability and carries no forward
  commitment.
- Audits: protocol state machine and downgrade ordering (audit 3/8),
  base64url/settings bounds and memory ownership across the fd handoff
  (audits 1/6), single-threaded per-connection concurrency (audit 5).
