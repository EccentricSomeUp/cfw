<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0080: Declarative request validation helpers

- Status: Accepted
- Date: 2026-11-29

## Context

ADR 0079 deferred the last Phase 8 item: "declarative,
bounds-checked request validation helpers (parameters, headers,
body fields) as an opt-in module; validation stays syntax-level —
business rules remain application code." Every application
re-implements the same checks: required headers, method allow-lists,
content-type gates, body-size caps, and bounded integer extraction
from path/query params. The framework already owns the parsers these
checks need (`cfw_request_header`, `cfw_route_match_param`,
`cfw_query_parse`, `cfw_uri_decode`), so the helpers are thin,
allocation-free composition over existing primitives.

## Decision

New module `cfw/validate.h`, prefix `cfw_validate_`, in two layers.

### Rule list

`cfw_validate_request(req, rules, count, scratch, failed_index)`
evaluates an ordered array of `cfw_validate_rule_t` against a
`cfw_request_t` and reports the index of the first failure. Rule
kinds:

- `CFW_VALIDATE_METHOD` — `number` is a `1u << cfw_http_method_t`
  bitmask of allowed methods.
- `CFW_VALIDATE_HEADER_PRESENT` / `CFW_VALIDATE_HEADER_EQUALS` —
  `name` must exist (nonempty value for PRESENT) / `value` must
  match exactly or case-insensitively per `CFW_VALIDATE_ICASE`.
- `CFW_VALIDATE_CONTENT_TYPE` — the request Content-Type's media
  type (parameters ignored) must equal `value`,
  case-insensitively. This is the correct gate before body parsing.
- `CFW_VALIDATE_BODY_MAX` — `req->body.size <= number`.
- `CFW_VALIDATE_ROUTE_PARAM` / `CFW_VALIDATE_ROUTE_PARAM_U64` —
  `name` must be a matched route parameter / must parse as a
  decimal integer in `[number, number2]`.
- `CFW_VALIDATE_QUERY_PARAM` / `CFW_VALIDATE_QUERY_PARAM_U64` — the
  same for query parameters; requires `scratch` (below).

Result contract: `CFW_OK` when every rule passes;
`CFW_ERROR_INVALID_ARGUMENT` with `*failed_index` set to the failing
rule's index on the first failure; `CFW_ERROR_NOMEM` when `scratch`
cannot hold the query parse (only for query rules). Applications
pair a failure with `cfw_error_respond(res, 400)` — the helpers
never touch the response.

### Typed scalar validators

Pure functions over `cfw_strview_t`, no allocation:

- `cfw_validate_u64(text, min, max, out)` — canonical decimal
  (`[0-9]+`, no sign, no whitespace), inclusive bounds, overflow
  rejected.
- `cfw_validate_i64(text, min, max, out)` — optional single `-`,
  `INT64_MIN` handled without negation overflow.
- `cfw_validate_token(text)` — RFC 9110 token characters (reuses the
  internal field-name grammar helper).

Numeric rules and helpers reject percent-encoded input: a route or
query value containing `%` fails digit validation. This is
deliberate — canonical unencoded integers are the only accepted form,
which keeps validation syntax-level and predictable.

### Scratch context

Query rules need decoded pairs, and `cfw_query_parse` requires a
caller scratch of `query->size + 1` bytes plus a pair array. Rather
than hide an allocation, `cfw_validate_scratch_t` is explicit:

```c
typedef struct cfw_validate_scratch {
    char *data;                 /* >= query->size + 1 */
    size_t size;
    cfw_query_pair_t *pairs;    /* pair storage */
    size_t pair_capacity;
} cfw_validate_scratch_t;
```

Applications size it once (e.g. from an arena at dispatch setup, or a
fixed stack buffer sized to `max_head_size`) and share it across
requests — it is stateless between calls. Rules that need it fail
with `CFW_ERROR_NOMEM` when undersized; header/route/body rules
never touch it, so `scratch == NULL` is valid for rule lists without
query kinds.

### Extraction helpers

For values applications consume (not just check):

- `cfw_validate_query_get(req, name, scratch, &pair)` — first
  matching decoded query pair.
- `cfw_validate_body_field_get(req, name, scratch, &pair)` — first
  matching pair in an `application/x-www-form-urlencoded` body
  (parsed with the same `cfw_query_parse`; callers gate on
  `CFW_VALIDATE_CONTENT_TYPE` first).
- Route params reuse `cfw_route_match_param` /
  `cfw_route_param_decode`; no duplicate API.

## Alternatives considered

- **A rule DSL / mini-language**: rejected — parsing overhead,
  worse error positions, and no benefit over a C array of structs
  for the syntax-level checks in scope.
- **Hidden allocation inside the module**: rejected — the framework
  has no general allocator; an arena dependency would couple
  validation to dispatch setup for no gain. Explicit scratch matches
  the codebase's caller-scratch convention.
- **JSON body field validation**: deferred — JSON parsing is a
  separate, larger dependency decision (Phase 12 territory); form
  bodies cover the common syntax-level case today.
- **Accumulating all failures**: rejected — fail-fast with the rule
  index is simpler, and applications almost always want the first
  violation only.

## Consequences

- Entirely additive: new header/module, no changes to existing
  structs or behavior. Default-off by nature (helpers are called
  explicitly).
- Validation failure maps cleanly onto `cfw_error_respond` /
  `cfw_error_handler_*` from ADR 0079 for consistent 400s.
- Numeric rules are deliberately strict (canonical decimal only);
  documented so applications do not expect `%35`-style encodings to
  validate.
- Follow-up: JSON body-field helpers if a JSON parser is ever
  approved; per-route rule tables are an application concern (store
  `cfw_validate_rule_t` arrays next to route bindings).
