"""Source-level suppression directives.

A finding can be suppressed inline with a mandatory justification:

    /* cfw_analyze: ignore NULL_DEREF — caller validates the pointer */
    *p = 1;

or trailing on the finding's own line:

    *p = 1;  /* cfw_analyze: ignore NULL_DEREF — caller contract */

The directive applies to findings on the line the comment sits on and
to findings on the following line (so an own-line comment covers the
statement below it). RULE may be a rule name or ``all``/``*``. A
directive without a non-empty reason is ignored and reported —
suppressions without justification should not survive review.
"""

from __future__ import annotations

import re

# Everything after "cfw_analyze:" up to the comment close (or end of
# line) is directive text.
_DIRECTIVE_RE = re.compile(r"cfw_analyze:\s*ignore\s+([A-Za-z_*]+)(.*)")
_COMMENT_END_RE = re.compile(r"\*/")
_WS_RE = re.compile(r"\s+")


def _clean_reason(text):
    """Strip comment closers and collapse whitespace; return reason or
    None when empty or a bare separator remains."""
    text = _COMMENT_END_RE.split(text, 1)[0]
    text = text.strip()
    # Accept an optional "--"/"-"/":" separator between rule and reason.
    text = re.sub(r"^[-:—–]+\s*", "", text).strip()
    if not text:
        return None
    return _WS_RE.sub(" ", text)


def parse_suppressions(text):
    """Parse one file's source text.

    Returns (directives, malformed) where directives maps a 1-based
    line number to a list of (rule, reason) applying to that line and
    the next, and malformed lists (line, raw) for reason-less
    directives.
    """
    directives = {}
    malformed = []
    for lineno, line in enumerate(text.splitlines(), 1):
        m = _DIRECTIVE_RE.search(line)
        if not m:
            continue
        rule = m.group(1)
        reason = _clean_reason(m.group(2))
        if reason is None:
            malformed.append((lineno, line.strip()))
            continue
        for target in (lineno, lineno + 1):
            directives.setdefault(target, []).append((rule, reason))
    return directives, malformed


def apply_suppressions(findings, directives):
    """Split findings into (kept, suppressed). Each suppressed entry is
    (finding, reason)."""
    kept = []
    suppressed = []
    for f in findings:
        match = None
        for rule, reason in directives.get(f.line, ()):
            if rule in ("all", "*") or rule == f.rule:
                match = reason
                break
        if match is not None:
            suppressed.append((f, match))
        else:
            kept.append(f)
    return kept, suppressed
