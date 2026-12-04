"""Findings baseline: a checked-in waiver list with ratchet semantics.

The baseline file lists findings the project has already triaged —
either false positives from analyzer gaps or findings defended at a
boundary the intraprocedural pass cannot see. CI fails only on
findings NOT in the baseline, so the list can only shrink: fixing or
removing a finding leaves a stale entry that should be deleted.

Entry format (one per line, '#' starts a comment):

    path/to/file.c:LINE            # suppress every rule at LINE
    path/to/file.c:LINE:RULE       # suppress only RULE at LINE

Paths are normalized before matching (os.sep -> '/', leading './'
and '../' stripped), so entries use repo-relative paths like
'src/cfw/hpack.c:577:NULL_DEREF' regardless of the directory the
analyzer is invoked from.
"""

from __future__ import annotations

import os


def norm_path(path):
    p = path.replace(os.sep, "/")
    while p.startswith("./"):
        p = p[2:]
    while p.startswith("../"):
        p = p[3:]
    return p


def load_baseline(path):
    """Parse a baseline file.

    Returns (lines, keyed): 'lines' holds (file, line) pairs that
    suppress every rule at that location; 'keyed' holds
    (file, line, rule) triples that suppress only that rule.
    """
    lines = set()
    keyed = set()
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            spec = raw.split("#", 1)[0].strip()
            if not spec:
                continue
            head, sep, tail = spec.rpartition(":")
            if sep and tail.isdigit():
                lines.add((norm_path(head), int(tail)))
                continue
            # Rule-qualified form: file:line:RULE — split the rule
            # off first, then require a numeric line before it.
            head2, sep2, mid = head.rpartition(":")
            if sep2 and mid.isdigit() and tail:
                keyed.add((norm_path(head2), int(mid), tail))
    return lines, keyed


def is_baselined(finding, baseline):
    lines, keyed = baseline
    nf = norm_path(finding.file)
    if (nf, finding.line) in lines:
        return True
    return (nf, finding.line, finding.rule) in keyed


def write_baseline(path, findings):
    """Regenerate a baseline file from the current findings."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# cfw_analyze findings baseline — triaged findings only.\n"
                 "# Format: path:line[:RULE]  (# starts a comment).\n"
                 "# Regenerate with: python3 -m cfw_analyze --update-baseline\n"
                 "# Entries are matched after path normalization, so\n"
                 "# repo-relative paths work from any invocation dir.\n")
        for f in findings:
            fh.write(f"{f.file}:{f.line}:{f.rule}  # {f.message}\n")
