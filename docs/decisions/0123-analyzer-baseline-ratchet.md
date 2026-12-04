<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0123: cfw_analyze findings baseline ratchet

- Status: accepted — implemented (`--baseline`/`--update-baseline`,
  `tools/analyzer/baseline.txt`, `scripts/cfw-analyze.sh`)
- Date: 2026-12-04

## Context

`tools/analyzer/cfw_analyze` (see `docs/tools-roadmap.md`) is a
stdlib-only intraprocedural memory-safety analyzer. Its first full
run over `src/cfw` produced 13 `possible` `NULL_DEREF` findings —
indistinguishable noise without triage, so the tool could not gate
anything. `docs/tools-roadmap.md` prescribes the fix: triage the
findings, then adopt the coverage-floor ratchet pattern
(`CFW_COV_MIN_*`: a checked-in baseline where only *new* findings
fail).

Triage (2026-12-04) found 12 analyzer false positives — `&&`
short-circuit, NULL/size guard correlation, and cross-function
validation the intraprocedural pass cannot see — and 1 real
robustness gap (`cfw_http2_app_adopt_upgrade` accepted a body span
with `size != 0` and `data == NULL`), fixed at the boundary with
regression test `h2a_adopt_upgrade_args`.

## Decision

- **Baseline file.** `tools/analyzer/baseline.txt` lists triaged
  findings as `path:line[:RULE]` entries with `#` comments carrying
  per-finding justification. Paths match after normalization
  (`./`, `../`, os.sep), so repo-relative entries work from any
  invocation directory.
- **Ratchet semantics.** `--baseline FILE` suppresses listed
  findings; the exit status reflects only NEW findings. The
  baseline may only shrink — `--update-baseline FILE` regenerates
  it after intentional triage, and stale entries are deleted.
- **Invocation.** `scripts/cfw-analyze.sh` wraps the gate for
  repo-root use, scanning `src/cfw` **and** `include/cfw` (public
  headers carry the typedefs and `#define` constants that resolve
  most partial functions) plus `--include-generated` build headers.
  `scripts/cfw-test-map.sh` suggests it for any `src/cfw` or
  `include/cfw` change — the fastest inner-loop memory-safety
  signal.
- **CI wiring deferred.** Making it a merge gate needs a workflow
  edit (`ci.yml` job + the analyzer's own unittest suite leg);
  recorded here so the decision is not lost. The script is the
  supported entry point until then.

## Consequences

- Every future `NULL_DEREF`/`USE_AFTER_FREE`/`DOUBLE_FREE`/
  `MEMORY_LEAK`/bounds finding outside the baseline fails
  `scripts/cfw-analyze.sh` — new memory-safety hypotheses surface
  at author time, not audit time.
- Baseline entries are location-keyed: unrelated edits that shift a
  baselined line will surface it as "new" and require re-triage —
  intentional friction, matching the coverage-floor philosophy.
- Analyzer false-positive classes are documented per entry, giving
  `docs/tools-roadmap.md` item 7 (interprocedural summaries) a
  concrete hit list.
