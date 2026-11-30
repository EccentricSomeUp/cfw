# ADR 0103: Bounds-checked argv/env configuration helpers

- Status: accepted
- Date: 2026-11-30
- Supersedes: none
- Related: ADR 0000-series config scalars (`cfw/config.h`),
  Phase-13 roadmap "bounds-checked configuration parsing helper"

## Context

`cfw/config.h` already provides bounds-checked scalar parsers
(`cfw_config_u64`/`_i64`/`_bool`). What is still missing — and what
every C application hand-rolls — is locating values: scanning `argv`
for `--name`/`--name=value` forms and copying `getenv` results into
bounded storage. Hand-rolled versions routinely mishandle `--name`
at end-of-argv, `--name=` empty values, `-` lookalikes, and env vars
larger than the caller's buffer.

## Decision

Extend `include/cfw/config.h` with two additive helpers; no new
header, no allocation, C11 only:

```c
/* argv scan: finds "--name=value" (value = inline text, possibly
 * empty) or "--name" (value = next argv element). A trailing bare
 * "--name" with no following element is a flag: returns 1 with
 * *value == NULL. Returns 0 when absent (*value set NULL).
 * First match wins. */
CFW_API int cfw_config_argv_find(int argc, char *const argv[],
                                 const char *name,
                                 const char **value);

/* env lookup: copies getenv(name) into buf; CFW_OK on success,
 * CFW_ERROR_NOT_FOUND when unset, CFW_ERROR_OVERFLOW (with *needed
 * set to required size including NUL) when buf is too small. */
CFW_API cfw_status_t cfw_config_env_get(const char *name,
                                        char *buf, size_t size,
                                        size_t *needed);
```

Semantics pinned down:

- `name` must be non-empty, start with an ASCII letter or `_`, and
  contain only `[A-Za-z0-9_-]` — the same portable env-var shape;
  anything else is `CFW_ERROR_INVALID_ARGUMENT` before any scan.
- argv matching is exact on the `--name` prefix followed by `=` or
  end-of-arg: `--namex`, `--name-x`, and positional args never
  match. `--name=` yields an empty-string value.
- Bare `--name` consumes the next argv element as its value,
  including values that begin with `-` (so `--port -1` is a value,
  not a flag); a trailing bare `--name` is a flag (`*value == NULL`).
- `--` terminates option scanning: everything after it is positional
  and never matches.
- env values may contain anything except NUL (getenv contract);
  embedded content is copied verbatim.

## Consequences

- Applications get correct, bounded argv/env access without new
dependencies; scalar validation still composes through the existing
`cfw_config_*` parsers.
- API is additive; `config.h` grows two functions, no struct or ABI
  change to existing symbols.
- `getenv` remains the underlying mechanism — thread-safety caveats
  are unchanged and documented (call during single-threaded startup
  or accept the platform's getenv semantics).

## Alternatives considered

- **Full argv parser (flags, `-x`, `--`, grouping):** rejected as
  scope creep; applications need lookup, not a parser framework.
- **New `cfw/cli.h` header:** rejected; `config.h` is the existing
  home for configuration input helpers.
- **Returning allocated strings:** rejected; the framework avoids
  hidden allocation in helpers (callers own buffers).

## Verification

- Unit tests: `--name value`, `--name=value`, bare-flag vs missing
  value, `--` terminator, name-prefix non-matches, invalid names,
  env found/empty/overflow/not-found.
- All presets green; audit file per convention.
