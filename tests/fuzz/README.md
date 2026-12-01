<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Fuzz corpus

`corpus/` contains hand-written adversarial HTTP/1.1 inputs replayed by the
`http_fuzz_corpus` unit test (`tests/unit/test_http_fuzz.c`). Each file is
fed verbatim through the request-head parser, framing logic, chunked
decoder, and the full `cfw_http1_server` pipeline; any crash or sanitizer
report is a test failure.

The corpus complements — it does not replace — the deterministic mutation
fuzzer (`http_fuzz_mutation`), which mutates embedded seeds with a
fixed-seed PRNG.

The same directory is also the seed corpus for the coverage-guided
libFuzzer targets (`fuzz_http`, `fuzz_uri`, `fuzz_query`,
`fuzz_multipart`, `fuzz_head_reader`,
`fuzz_ws_proto`, `fuzz_crypto`,
`fuzz_http1_conn`, `fuzz_http1_seq`, `fuzz_http2_seq`, `fuzz_ws_client`,
`fuzz_ws_server`, `fuzz_http_client`,
`fuzz_static`, `fuzz_compress`; ADR 0077, built with `CFW_ENABLE_FUZZING=ON`).
Crashes found by the fuzzer should be added here as regression seeds.

When adding entries:

- Use descriptive `NN-name.http` filenames so ordering and intent are clear.
- Cover parser edge cases: ambiguous framing (`Content-Length` vs
  `Transfer-Encoding`), obs-fold, bare-LF line endings, chunk extensions
  and trailers, malformed chunk sizes, oversized length digits, pipelined
  requests, upgrade requests, and truncated inputs.
- Keep files small (the test reads at most 8 KiB per file).
- Inputs may contain arbitrary bytes, including NULs.

`seq-NN-*.bin` seeds target `fuzz_http1_seq`, the stateful
event-sequence target: its input is a script of peer actions —
`[op:1][len:2 LE][payload]` where `op & 3` is SEND (dribble bytes to
the peer), EOF (`shutdown(SHUT_WR)`), CLOSE (drop the peer fd), or
WAIT (idle iteration). This reaches interleavings a flat byte stream
cannot express: half-bodies followed by orderly EOF, pipelined
requests, and abrupt teardown mid-message.

`h2seq-NN-*.bin` seeds target `fuzz_http2_seq`, the same action-script
format over `cfw_http2_conn`: SEND payloads are raw HTTP/2 bytes
(client preface, SETTINGS, HEADERS/DATA/RST_STREAM/WINDOW_UPDATE/
GOAWAY/PING frames). The target answers each request header block
with a 200 response whose body exceeds the flow-control window, so
window-retry, stream-teardown, and half-close paths are exercised.

`fuzz_static` interprets input as `"[METHOD ]path\nName: value\n..."`:
the first line carries an optional method token (GET/HEAD honored;
other tokens map to POST) and a path — a bare line with no space is a
GET path for legacy seeds — and each following `Name: value` line
becomes a request header, reaching the conditional-request surface
(Range, If-Match/If-None-Match, If-Modified-Since/If-Unmodified-Since,
If-Range, Accept-Encoding). An empty line ends the header block. The
mount root is `corpus/` itself, so paths like `/01-get-basic.http`
serve real corpus files. `static-NN-*.seed` entries document the
grammar.

`fuzz_compress` targets the ADR 0119 response-compression path:
input is `[flags:1][accept-encoding value]` — flag bits select HEAD
vs GET, a pre-seeded Content-Encoding, and a streaming body; the
rest becomes the Accept-Encoding field value (CR/LF stripped). The
target asserts gzip magic whenever a gzip content-encoding is
emitted.

## Grammar dictionaries

`dicts/` holds libFuzzer dictionaries (`-dict=`) per grammar family:
`http.dict` (methods, versions, framing headers, chunked tokens),
`ws.dict` (frame opcodes, masking, length encodings), `uri.dict`
(percent-encoding, delimiters, query forms), `multipart.dict`
(boundaries, part headers), `static.dict` (traversal and encoding
edge forms), `h2.dict` (HTTP/2 preface, frame types, flags, HPACK
tokens). Dictionaries reach deeper parser states faster than raw
byte mutation alone.

`run.sh` executes every target with its dictionary, the shared
corpus, and a per-target time budget:

```sh
cmake --preset fuzz && cmake --build --preset fuzz
tests/fuzz/run.sh [build-dir] [seconds-per-target]
```

## Custom mutators

`fuzz_mutate.c` (ADR 0104) provides `LLVMFuzzerCustomMutator` /
`LLVMFuzzerCustomCrossOver` for every parser target except `crypto`.
Mutations splice per-family grammar fragments (request lines, headers,
chunked tokens, WS frame headers, URI/query forms, multipart parts,
traversal paths) with parent slices and classic havoc ops, so valid
prefixes with mutated tails reach deep parser states quickly. The
engine is deterministic per libFuzzer seed and stays within the
caller's size cap; the standalone corpus driver ignores it.

Crash artifacts land in `build/fuzz-artifacts/`; minimize and add
them to `corpus/` as regression seeds.
