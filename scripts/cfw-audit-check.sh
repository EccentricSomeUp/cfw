#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Verifies the audit -> test coverage map (tests/audit-map.txt) against
# docs/security/audit-catalog.md:
#   1. every numbered audit section has at least one mapped reference
#   2. every reference resolves (registered test name, repo path,
#      CMake preset, or CI job)
#
# Exit status is non-zero on any violation. See
# docs/security/audit-test-matrix.md for the prose matrix.

set -eu

cd "$(dirname "$0")/.."

CATALOG=docs/security/audit-catalog.md
MAP=tests/audit-map.txt

fail=0

# Audit ids are the "## N." headings of the catalog.
expected=$(sed -n 's/^## \([0-9][0-9]*\)\. .*/\1/p' "$CATALOG" | sort -un)
if [ -z "$expected" ]; then
    echo "cfw-audit-check: no numbered audits found in $CATALOG" >&2
    exit 1
fi

# Collect mapped ids; reject malformed lines.
mapped=$(awk '
    /^[[:space:]]*($|#)/ { next }
    NF != 2 { printf "malformed line %d: %s\n", NR, $0 > "/dev/stderr"; bad=1; next }
    $1 !~ /^[0-9]+$/ || $2 !~ /^(test|file|preset|job):.+/ {
        printf "malformed line %d: %s\n", NR, $0 > "/dev/stderr"; bad=1; next
    }
    { print $1 }
    END { if (bad) exit 1 }
' "$MAP" | sort -un) || {
    echo "cfw-audit-check: $MAP has malformed lines" >&2
    exit 1
}

# 1. Every catalog audit must have coverage.
for id in $expected; do
    if ! printf '%s\n' "$mapped" | grep -qx "$id"; then
        echo "cfw-audit-check: audit $id has no mapped coverage" >&2
        fail=1
    fi
done

# 2. Every reference must resolve.
awk '
    /^[[:space:]]*($|#)/ { next }
    NF == 2 && $1 ~ /^[0-9]+$/ && $2 ~ /^(test|file|preset|job):.+/ {
        print $1 "\t" $2
    }
' "$MAP" | while IFS="$(printf '\t')" read -r id ref; do
    kind=${ref%%:*}
    val=${ref#*:}
    case $kind in
        test)
            # Registered case names appear as "name" literals under tests/.
            if ! grep -rqF "\"$val\"" tests/; then
                echo "cfw-audit-check: audit $id test ref '$val' not found under tests/" >&2
                exit 1
            fi
            ;;
        file)
            if [ ! -e "$val" ]; then
                echo "cfw-audit-check: audit $id file ref '$val' does not exist" >&2
                exit 1
            fi
            ;;
        preset)
            if ! grep -q "\"name\": *\"$val\"" CMakePresets.json; then
                echo "cfw-audit-check: audit $id preset '$val' not in CMakePresets.json" >&2
                exit 1
            fi
            ;;
        job)
            # Job ids are the keys under 'jobs:' in ci.yml.
            if ! awk -v job="$val" '
                /^jobs:/ { injobs=1; next }
                injobs && /^  [a-zA-Z0-9_-]+:/ {
                    name=$1; sub(":$", "", name)
                    if (name == job) { found=1; exit }
                }
                END { exit !found }
            ' .github/workflows/ci.yml; then
                echo "cfw-audit-check: audit $id job '$val' not in ci.yml" >&2
                exit 1
            fi
            ;;
    esac
done || fail=1

# Summary table.
printf '%-6s %s\n' "audit" "refs"
awk '
    /^[[:space:]]*($|#)/ { next }
    NF == 2 { count[$1]++ }
    END { for (id in count) printf "%-6s %d\n", id, count[id] }
' "$MAP" | sort -n

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "cfw-audit-check: OK — all audits mapped and all refs resolve"
