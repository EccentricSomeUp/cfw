<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: argv/env configuration helpers (ADR 0103)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: API misuse/ownership/lifetime, integer
  overflow/bounds, denial-of-service resistance
- Scope: `include/cfw/config.h`, `include/cfw/status.h`
  (`CFW_ERROR_NOT_FOUND`), `src/cfw/config.c`,
  `src/cfw/status.c`, `tests/unit/test_config.c`,
  `tests/unit/test_status.c`

## Goals

- Verify argv scanning cannot read out of bounds, mismatch names,
  or misinterpret `--`/positional arguments.
- Verify env copy is bounded, reports required size on overflow,
  and validates names before touching the environment.
- Verify the appended enum value preserves ABI (append-only
  contract in status.h).

## Method

- Manual review of `cfw_config_argv_find`: exact-length + `=`
  boundary checks prevent `--namex`/`--name-y` false matches;
  `arg[2] == '\0'` detects the `--` terminator before prefix
  matching; NULL argv elements are skipped; a trailing bare
  `--name` yields `*value == NULL` (flag) rather than reading past
  argc; `--name=` yields a valid empty-string pointer.
- Review of `cfw_config_env_get`: name validation
  (`[A-Za-z_][A-Za-z0-9_-]*`) runs before `getenv`; `strlen(env)+1`
  cannot overflow (getenv strings are bounded by the platform);
  `size < len` returns OVERFLOW with `*needed` set and buf
  untouched; `buf == NULL` rejected only on the success path after
  size checks — documented order keeps NOT_FOUND/OVERFLOW
  observable without a buffer.
- Enum append: `CFW_ERROR_NOT_FOUND` added at the end of
  `cfw_status_t` per the append-only rule; `cfw_status_string`
  maps it; existing values unchanged.
- Tests cover both `--name value`/`--name=value`/flag/terminator/
  prefix-rejection/dash-values and env found/exact-fit/overflow/
  unset/empty/invalid-name paths.
- Presets: `debug`, `sanitizers`.

## Findings

- No defects found. `getenv` thread-safety caveat documented in
  the header (call during single-threaded startup).

## Results

- `debug`: see commit-time verification.
- `sanitizers`: see commit-time verification.
- Applicable catalog audits: API misuse/ownership, integer
  overflow/bounds, DoS resistance — covered; no parser state
  machine, concurrency, platform, or license surface.
