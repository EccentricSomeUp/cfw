<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: grammar-fragment fuzz mutators (ADR 0104)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety and undefined behavior, integer
  overflow/bounds, API misuse
- Scope: `tests/fuzz/fuzz_mutate.c`, `tests/fuzz/fuzz_mutate.h`,
  `tests/fuzz/fuzz_*.c` hook wiring, `tests/CMakeLists.txt`

## Goals

- Verify the mutator cannot write outside caller-provided buffers,
  read out of bounds, or invoke undefined behavior under ASan/UBSan
  on every libFuzzer mutation.
- Verify the libFuzzer hook signatures match the LLVM 18 ABI
  (`LLVMFuzzerCustomCrossOver` returns `size_t` and takes
  `MaxOutSize` by value — an early draft used the older
  `void`/`size_t *out_size` form and crashed immediately; caught by
  the first fuzz run).

## Method

- Manual review of every write in `cfw_fuzz_mutate`:
  construction helpers write only into the pre-reserved scratch
  buffer bounded by `cap = min(max_size, 1 MiB)`; havoc ops
  bounds-check `pos`, span lengths, and growth against `cap` before
  every `memmove`/`memcpy`; crossover writes directly into `out`
  bounded by `min(max(s1,s2), max_out, 1 MiB)`.
- Overlapping-copy audit: the clone-span havoc op initially used
  `memcpy` for a potentially overlapping source/destination —
  ASan flagged `memcpy-param-overlap` on the first real fuzz run;
  fixed to `memmove`.
- libFuzzer contract verified against compiler-rt 18.1.3
  `FuzzerMutate.cpp`: custom crossover receives `U.data()`/`U.size()`
  (= `MaxSize`) by value and returns the new length; signatures now
  match exactly.
- Empirical: all 11 wired targets built with `-fsanitize=fuzzer,
  address,undefined` and run 12–16 s each — millions of execs,
  corpus growth, zero sanitizer reports. `gcc -fsyntax-only
  -Wall -Wextra -Werror` clean for the standalone-driver path.

## Findings

- Fixed during development: wrong crossover ABI (SEGV on first run),
  overlapping `memcpy` in clone-span havoc (ASan report).
- No remaining defects. The scratch buffer is a single static
  allocation reused across mutations (reachable, not a leak); the
  standalone corpus driver never calls the mutator.

## Results

- Fuzz preset (Clang, libFuzzer+ASan+UBSan): 11/11 wired targets
  clean; `crypto` intentionally unwired.
- Applicable catalog audits: memory safety/UB, integer
  overflow/bounds, API misuse — covered; no parser, concurrency,
  platform, license, or DoS surface beyond fuzz throughput.
