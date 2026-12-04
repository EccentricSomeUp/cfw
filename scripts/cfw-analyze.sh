#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Memory-safety analyzer ratchet gate (docs/tools-roadmap.md "make the
# analyzer a real gate"). Scans src/cfw with the checked-in baseline
# and exits nonzero only on NEW findings versus
# tools/analyzer/baseline.txt — triaged false positives and
# boundary-defended sites are suppressed, everything else gates.
#
# Stdlib-only Python; runs in seconds, safe for inner-loop use.
#
# Usage: scripts/cfw-analyze.sh [analyzer args] [paths...]
#   No paths defaults to "src/cfw include/cfw examples" — public
#   headers must be scanned too: they carry the typedefs and #define
#   constants (array sizes, limits) that resolve most
#   "variably-modified array type" partials in the .c files.
#   examples/ is user-facing documentation of correct usage, so it
#   gates too. tests/ is deliberately NOT gated: property/fuzz tests
#   contain intentional adversarial patterns that would drown the
#   ratchet in noise — scan it ad hoc instead.
#   --include-generated picks up build/*/include/cfw headers when a
#   preset has been configured.
#   Regenerate the baseline after intentional triage changes with:
#     scripts/cfw-analyze.sh --update-baseline tools/analyzer/baseline.txt

set -eu

cd "$(dirname "$0")/.."

if [ "$#" -eq 0 ]; then
    set -- src/cfw include/cfw examples
fi

exec env PYTHONPATH=tools/analyzer python3 -m cfw_analyze \
    --include-generated \
    --config tools/analyzer/cfw-analyze.json \
    --baseline tools/analyzer/baseline.txt \
    "$@"
