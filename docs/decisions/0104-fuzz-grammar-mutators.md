# ADR 0104: Grammar-fragment custom mutators for libFuzzer targets

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0077 added coverage-guided fuzz targets for every wire parser
and `tests/fuzz/dicts/` added per-family dictionaries, closing the
first half of the testing roadmap's "fuzzing maturity" item. The
remaining half is custom mutators: "valid prefixes with mutated
tails reach deeper parser states faster" than raw byte mutation or
dictionary-token insertion alone.

libFuzzer supports `LLVMFuzzerCustomMutator` and
`LLVMFuzzerCustomCrossOver`. Once defined, the custom mutator
*replaces* the built-in mutation engine entirely, so it must also
cover the classic havoc operations (bit flips, byte sets, slice
deletion/insertion, interesting-value overwrites) — the fragment
logic is additive, not a replacement for general mutation.

## Decision

Add `tests/fuzz/fuzz_mutate.c` + `fuzz_mutate.h`, a deterministic,
seed-driven mutator shared by the parser targets:

- `cfw_fuzz_mutate(data, size, max_size, seed, family)` performs
  in-place mutation and returns the new size (always `<= max_size`).
- `cfw_fuzz_crossover(d1, s1, d2, s2, out, out_size, max_size,
  seed, family)` splices two parents at random cut points.

Both use a splitmix64 PRNG seeded from libFuzzer's per-call `Seed`
so runs are reproducible from `-seed=`.

Mutation strategies, weighted:

1. **Fragment splice (~35%)** — compose the output from 1–8 grammar
   fragments for the target's family, with occasional slices of the
   parent input interleaved. Reaches deep states (chunked trailers,
   folded headers, WS control-frame interleaving) that random bytes
   almost never produce.
2. **Fragment insert (~30%)** — keep the parent and insert one or
   two fragments at random offsets, then apply a few havoc ops.
   Explores "valid prefix + mutated tail" around an existing seed.
3. **Havoc (~35%)** — classic mutations on the parent: bit flips,
   interesting byte/word overwrites, slice delete/clone/insert,
   arithmetic nudges. Required because the custom mutator fully
   replaces libFuzzer's engine.

Families mirror the existing targets: `HTTP` (request and head
bytes: methods, headers, chunked framing, trailers),
`HTTP_RESP` (status lines, response headers, response chunked
bodies), `URI`, `QUERY`, `MULTIPART`, `WS` (binary frame header
and UTF-8 payload fragments), `PATH` (static-file traversal
strings). Crypto and state-machine-only targets keep the default
engine.

Wired targets: `http`, `head_reader`, `http1_conn` (HTTP),
`http_client` (HTTP_RESP), `uri`, `query`, `multipart`, `ws_proto`,
`ws_server`, `ws_client` (WS), `static` (PATH).

The standalone corpus-replay driver (`fuzz_driver.c`) is unaffected
— the mutator symbols are inert there.

## Consequences

- Deeper parser states are reachable in fuzzing wall-clock time;
  corpus minimization may produce inputs that only the mutator
  could construct, so corpus entries remain valid seeds for the
  standalone driver regardless.
- The mutator is test-only code: no ABI, no runtime dependency, no
  new third-party code. It must still be memory-safe under ASan/UBSan
  because libFuzzer builds run it on every mutation.
- Dictionaries remain useful for `-dict=` token suggestions inside
  havoc ops is out of scope; fragment tables cover the structured
  cases.

## Verification

- Build `cmake --preset fuzz` with Clang (libFuzzer mode) and run
  each wired target briefly; confirm the mutator is exercised
  (new coverage units / corpus growth) and no sanitizer reports.
- Replay the full corpus through the standalone driver path on a
  non-libFuzzer build to confirm no regression.
