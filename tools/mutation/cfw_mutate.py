#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Minimal source mutator for cfw (testing-roadmap: mutation testing).

Mutates comparison and logical operators in src/cfw/*.c one site at
a time, rebuilds cfw_unit_tests incrementally, and runs the unit
suite (or a per-file filter subset) as the kill oracle. Reports
killed / survived / invalid / timeout per file and a total kill
rate — the honest answer to "are the tests actually testing?".

This is a deliberate lightweight alternative to Mull/mutagen: it
needs only Python 3 stdlib + the debug preset. It is NOT a CI gate;
run it before releases or when changing parser/security-critical
code. Typical cost is ~30-60s per mutant.

Usage:
    python3 tools/mutation/cfw_mutate.py [options]

Options:
    --files F [F ...]   src files to mutate (default: the parser and
                        dispatch core below)
    --max-per-file N    mutants per file, evenly spaced (default 12)
    --build-dir DIR     preset build dir (default build/debug)
    --timeout SEC       per-mutant test timeout (default 240)
    --filter TEXT       run only unit cases matching TEXT for every
                        file (default: per-file suite map, else all)
    --list              print mutation sites without mutating
    -h, --help          this help

Kill semantics: a mutant is KILLED when the test run exits nonzero
(assertion failure, sanitizer report, crash) or times out; SURVIVED
when the suite passes; INVALID when the mutant does not compile.
"""

import argparse
import json
import os
import re
import subprocess
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
UNIT_BIN = os.path.join("tests", "cfw_unit_tests")

DEFAULT_FILES = [
    "src/cfw/http1.c",
    "src/cfw/http1_conn.c",
    "src/cfw/http.c",
    "src/cfw/dispatch.c",
    "src/cfw/ws.c",
    "src/cfw/hpack.c",
    "src/cfw/http2_frame.c",
    "src/cfw/multipart.c",
    "src/cfw/uri.c",
    "src/cfw/cookie.c",
    "src/cfw/query.c",
    "src/cfw/codec.c",
    "src/cfw/strview.c",
    "src/cfw/signed.c",
    "src/cfw/validate.c",
    "src/cfw/csrf.c",
    "src/cfw/session.c",
    "src/cfw/security_headers.c",
    "src/cfw/route.c",
    "src/cfw/static.c",
    "src/cfw/buffer.c",
    "src/cfw/arena.c",
    "src/cfw/checked_arithmetic.c",
    "src/cfw/time.c",
    "src/cfw/fs.c",
    "src/cfw/random.c",
    "src/cfw/ratelimit.c",
    "src/cfw/error_response.c",
    "src/cfw/status.c",
]

# file -> unit-test --filter substrings. The filter matches suite or
# case names; several filters run the binary once each.
FILE_FILTERS = {
    "src/cfw/http1.c": ["http1", "server", "oracle"],
    "src/cfw/http1_conn.c": ["http1_conn", "server"],
    "src/cfw/http.c": ["http", "dispatch", "server", "prop_parse"],
    "src/cfw/dispatch.c": ["dispatch", "server", "route", "prop_route"],
    "src/cfw/ws.c": ["ws"],
    "src/cfw/hpack.c": ["hpack", "http2", "prop_hpack"],
    "src/cfw/http2_frame.c": ["http2_frame", "hpack", "http2"],
    "src/cfw/multipart.c": ["multipart", "prop_parse"],
    "src/cfw/uri.c": ["uri", "prop_parse"],
    "src/cfw/query.c": ["query", "uri", "prop_parse"],
    "src/cfw/cookie.c": ["cookie", "prop_parse"],
    "src/cfw/codec.c": ["codec", "prop_codec"],
    "src/cfw/signed.c": ["signed"],
    "src/cfw/validate.c": ["validate"],
    "src/cfw/strview.c": ["strview", "prop_view"],
    "src/cfw/csrf.c": ["csrf", "session"],
    "src/cfw/session.c": ["session"],
    "src/cfw/security_headers.c": ["security_headers"],
    "src/cfw/error_response.c": ["error_response"],
    "src/cfw/status.c": ["status"],
    "src/cfw/route.c": ["route", "dispatch", "prop_route"],
    "src/cfw/static.c": ["static"],
    "src/cfw/buffer.c": ["buffer"],
    "src/cfw/arena.c": ["arena"],
    "src/cfw/checked_arithmetic.c": ["checked_arithmetic"],
    "src/cfw/time.c": ["time", "vclock"],
    "src/cfw/fs.c": ["fs"],
    "src/cfw/random.c": ["random"],
    "src/cfw/ratelimit.c": ["ratelimit"],
    "src/cfw/log.c": ["log"],
    "src/cfw/metrics.c": ["metrics"],
    "src/cfw/config.c": ["config"],
    "src/cfw/crypto.c": ["crypto"],
    "src/cfw/fd.c": ["fd"],
    "src/cfw/fdpass.c": ["fdpass"],
    "src/cfw/platform.c": ["platform"],
    "src/cfw/version.c": ["version"],
    "src/cfw/proxy.c": ["proxy"],
    "src/cfw/http_async.c": ["http_async"],
    "src/cfw/http_proxy.c": ["http_proxy"],
    "src/cfw/tls.c": ["tls"],
    "src/cfw/ws_client.c": [],
    "src/cfw/http_client.c": ["http_client"],
    "src/cfw/http2_client.c": ["http2_client"],
    "src/cfw/http2_client_async.c": ["http2_client_async", "http2"],
    "src/cfw/http2_conn.c": ["http2_conn", "http2"],
    "src/cfw/http2_app.c": ["http2_app", "http2"],
    "src/cfw/server.c": ["server"],
    "src/cfw/net.c": ["net"],
    "src/cfw/pollset.c": ["pollset"],
    "src/cfw/sync.c": ["sync"],
    "src/cfw/thread.c": ["thread"],
    "src/cfw/span.c": ["span", "prop_view"],
    "src/cfw/trace.c": ["trace", "tracer"],
    "src/cfw/tracer.c": ["tracer", "trace"],
}

# Files whose behavior is exercised by non-unit test binaries, or by
# several binaries at once. Maps source path -> list of
# (build target, binary path relative to the build dir, filter
# substrings or None to run the whole binary). A mutant is killed if
# ANY oracle fails; 'invalid' requires every oracle's build to fail.
FILE_ORACLES = {
    # ws_client has no unit suite; its coverage lives in the
    # integration binary (ws_client suite shares the binary with
    # chaos/http_client/pipeline, which have no --filter support).
    "src/cfw/ws_client.c": [("cfw_integration_tests",
                             os.path.join("tests",
                                          "cfw_integration_tests"),
                             None)],
    # The sim suite (ADR 0121 Phase A) replays http1_conn over a
    # virtual network with a seeded interleaving fuzz — a second,
    # differently-shaped oracle for the HTTP/1.x parser core.
    "src/cfw/http1_conn.c": [("cfw_unit_tests", UNIT_BIN,
                              ["http1_conn", "server"]),
                             ("cfw_sim_tests",
                              os.path.join("tests", "cfw_sim_tests"),
                              None)],
    "src/cfw/http1.c": [("cfw_unit_tests", UNIT_BIN,
                         ["http1", "server", "oracle"]),
                        ("cfw_sim_tests",
                         os.path.join("tests", "cfw_sim_tests"),
                         None)],
    "src/cfw/http.c": [("cfw_unit_tests", UNIT_BIN,
                        ["http", "dispatch", "server", "prop_parse"]),
                       ("cfw_sim_tests",
                        os.path.join("tests", "cfw_sim_tests"),
                        None)],
}

# Files that only compile into a non-default build configuration.
# Maps source path -> build dir (relative to the repo) whose preset
# enables the feature; overrides --build-dir for that file only.
FILE_BUILD_DIRS = {
    # tls.c is only compiled with CFW_ENABLE_TLS (debug-tls preset);
    # the default debug build excludes it entirely.
    "src/cfw/tls.c": "build/debug-tls",
}

# Ordered operator mutations. Multi-char operators must precede the
# single-char ones they contain.
MUTATIONS = [
    ("==", "!="),
    ("!=", "=="),
    ("<=", "<"),
    (">=", ">"),
    ("&&", "||"),
    ("||", "&&"),
    ("<", "<="),
    (">", ">="),
]

# Matches comments and literals so operator sites inside them are
# never mutated.
SKIP_RE = re.compile(
    r"//[^\n]*"          # line comment
    r"|/\*.*?\*/"        # block comment
    r'|"(?:\\.|[^"\\\n])*"'  # string literal
    r"|'(?:\\.|[^'\\\n])'"   # char literal
    , re.DOTALL)


def mutation_sites(text):
    """Return [(offset, old, new), ...] for every mutable operator
    occurrence outside comments, literals, and preprocessor lines,
    in file order."""
    import bisect

    masked = [(m.start(), m.end()) for m in SKIP_RE.finditer(text)]
    starts = [s for s, _ in masked]

    # Line-start offsets for the preprocessor check.
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def in_skip(off):
        i = bisect.bisect_right(starts, off) - 1
        return i >= 0 and off < masked[i][1]

    def in_preprocessor(off):
        li = bisect.bisect_right(line_starts, off) - 1
        ls = line_starts[li]
        nl = text.find("\n", ls)
        line = text[ls:nl if nl != -1 else len(text)]
        return line.lstrip().startswith("#")

    raw = []
    for seq, (old, new) in enumerate(MUTATIONS):
        for m in re.finditer(re.escape(old), text):
            off = m.start()
            end = off + len(old)
            if in_skip(off) or in_skip(end - 1) or \
                    in_preprocessor(off):
                continue
            before = text[off - 1] if off > 0 else " "
            after = text[end] if end < len(text) else " "
            if len(old) == 1:
                # Reject runs ('<<', '>>', '<=', '>=') and '->'.
                if before == old or after == old:
                    continue
                if old == ">" and before == "-":
                    continue
            else:
                # Two-char ops: reject when embedded in a longer run
                # of the same characters ('<<=', '!==', ...).
                if before in old or after in old:
                    continue
            raw.append((off, seq, old, new))
    # Keep the earliest operator at each offset (multi-char ops were
    # enumerated first, so they win over their single-char tails).
    raw.sort(key=lambda t: (t[0], t[1]))
    chosen = []
    last_end = -1
    for off, _seq, old, new in raw:
        if off >= last_end:
            chosen.append((off, old, new))
            last_end = off + len(old)
    return chosen


# --- logical-operator repair -------------------------------------------
# Mutating && <-> || inside a chain of the other operator produces
# unparenthesized mixing (a && b || c) that -Werror=parentheses
# rejects, hiding the mutant as "invalid". GCC's own suggestion is to
# parenthesize each && run inside the || expression; we apply the same
# rewrite so the mutant still compiles and exercises real semantics.

_EXPR_STOP_KEYWORDS = {
    "return", "case", "goto", "break", "continue", "do", "else",
    "if", "for", "while", "switch",
}


def _skip_mask(text):
    mask = bytearray(len(text))
    for m in SKIP_RE.finditer(text):
        mask[m.start():m.end()] = b"\x01" * (m.end() - m.start())
    return mask


def _depth_map(text, mask):
    """depth[i] = bracket nesting depth before char i. Brackets inside
    comments/strings (masked) do not count. Openers record the outer
    depth, closers record the interior depth."""
    depth = [0] * (len(text) + 1)
    d = 0
    for i, ch in enumerate(text):
        depth[i] = d
        if mask[i]:
            continue
        if ch in "([{":
            d += 1
        elif ch in ")]}":
            d -= 1
    depth[len(text)] = d
    return depth


def _is_ident_start(ch):
    return ch.isalpha() or ch == "_"


def _is_ident_char(ch):
    return ch.isalnum() or ch == "_"


def _lone_equals(text, mask, i):
    """True when text[i] == '=' is an assignment, not part of ==, !=,
    <=, >=, +=, -=, *=, /=, %=, &=, |=, ^=, <<=, >>=."""
    if text[i] != "=" or mask[i]:
        return False
    p = text[i - 1] if i > 0 else " "
    q = text[i + 1] if i + 1 < len(text) else " "
    return p not in "=!<>+-*/%&|^" and q != "="


def _keyword_at(text, mask, i, end):
    """If an identifier starts at i, return (word, word_end); else None."""
    if mask[i] or not _is_ident_start(text[i]):
        return None
    j = i
    while j < end and not mask[j] and _is_ident_char(text[j]):
        j += 1
    return text[i:j], j


def _boundary_in_gap(text, mask, depth, dd, a, b):
    """True when a hard expression boundary (statement delimiter,
    assignment, ternary, enclosing bracket, or statement keyword)
    sits between logical operators at offsets a and b."""
    j = a
    while j < b:
        if mask[j]:
            j += 1
            continue
        dj = depth[j]
        c = text[j]
        if dj == dd:
            if c in ";,?:)]}":
                return True
            if c == "=" and _lone_equals(text, mask, j):
                return True
            if c in "([{":
                j += 1  # operand-internal nested opener
                continue
            kw = _keyword_at(text, mask, j, b)
            if kw is not None:
                if kw[0] in _EXPR_STOP_KEYWORDS:
                    return True
                j = kw[1]
                continue
        elif dj == dd - 1 and c in "([{":
            return True  # opener of our own expression level
        elif dj < dd and c in ")]}":
            return True  # closer of an enclosing level
        elif dj < dd - 1:
            return True  # outside the enclosing expression entirely
        j += 1
    return False


def _extent_edge_left(text, mask, depth, dd, pos):
    """Scan left from pos for the start boundary of the logical
    expression; returns the offset just past it."""
    i = pos - 1
    n = len(text)
    while i >= 0:
        if mask[i]:
            i -= 1
            continue
        dj = depth[i]
        c = text[i]
        if dj == dd:
            if c in ";,?:)]}":
                return i + 1
            if c == "=" and _lone_equals(text, mask, i):
                return i + 1
            if _is_ident_char(c):
                # Scanning left, i is inside or at the end of an
                # identifier; find its start and check the word.
                ws = i
                while ws > 0 and not mask[ws - 1] and \
                        _is_ident_char(text[ws - 1]):
                    ws -= 1
                word = text[ws:i + 1]
                if word in _EXPR_STOP_KEYWORDS:
                    return i + 1
                i = ws - 1
                continue
        elif dj == dd - 1 and c in "([{":
            return i + 1
        elif dj < dd - 1:
            return i + 1
        i -= 1
    return 0


def _extent_edge_right(text, mask, depth, dd, pos):
    """Scan right from pos for the end boundary of the logical
    expression; returns the offset of the boundary char."""
    i = pos
    n = len(text)
    while i < n:
        if mask[i]:
            i += 1
            continue
        dj = depth[i]
        c = text[i]
        if dj == dd:
            if c in ";,?:)]}":
                return i
            if c == "=" and _lone_equals(text, mask, i):
                return i
            kw = _keyword_at(text, mask, i, n)
            if kw is not None:
                if kw[0] in _EXPR_STOP_KEYWORDS:
                    return i
                i = kw[1]
                continue
        elif dj == dd - 1 and c in "([{":
            return i
        elif dj < dd - 1:
            return i
        i += 1
    return n


def repair_logic_parens(text, mut_off):
    """If the mutation at mut_off created unparenthesized && / ||
    mixing, wrap each maximal && run inside the enclosing logical
    expression in parentheses (GCC's -Wparentheses fix). Returns the
    possibly-rewritten text."""
    if not (text.startswith("&&", mut_off) or
            text.startswith("||", mut_off)):
        return text
    mask = _skip_mask(text)
    depth = _depth_map(text, mask)
    dd = depth[mut_off]
    n = len(text)

    toks = []
    i = 0
    while i < n - 1:
        if not mask[i] and depth[i] == dd and \
                text[i] in "&|" and text[i + 1] == text[i] and \
                (i == 0 or text[i - 1] != text[i]) and \
                (i + 2 >= n or text[i + 2] != text[i]):
            toks.append((i, text[i:i + 2]))
            i += 2
            continue
        i += 1
    if not toks:
        return text
    midx = next((k for k, (p, _) in enumerate(toks) if p == mut_off),
                None)
    if midx is None:
        return text

    lo = midx
    while lo > 0 and not _boundary_in_gap(
            text, mask, depth, dd, toks[lo - 1][0], toks[lo][0]):
        lo -= 1
    hi = midx
    while hi + 1 < len(toks) and not _boundary_in_gap(
            text, mask, depth, dd, toks[hi][0], toks[hi + 1][0]):
        hi += 1
    seg = toks[lo:hi + 1]
    if not any(op == "&&" for _, op in seg) or \
            not any(op == "||" for _, op in seg):
        return text

    inserts = []
    k = 0
    while k < len(seg):
        if seg[k][1] != "&&":
            k += 1
            continue
        j = k
        while j + 1 < len(seg) and seg[j + 1][1] == "&&":
            j += 1
        first = seg[k][0]
        last_end = seg[j][0] + 2
        if k > 0:
            left_edge = seg[k - 1][0] + 2
        else:
            left_edge = _extent_edge_left(text, mask, depth, dd, first)
        if j + 1 < len(seg):
            right_edge = seg[j + 1][0]
        else:
            right_edge = _extent_edge_right(text, mask, depth, dd,
                                            last_end)
        l = left_edge
        while l < first and text[l] in " \t\n":
            l += 1
        r = right_edge
        while r > last_end and text[r - 1] in " \t\n":
            r -= 1
        inserts.append((l, "("))
        inserts.append((r, ")"))
        k = j + 1
    for pos, ch in sorted(inserts, key=lambda t: t[0], reverse=True):
        text = text[:pos] + ch + text[pos:]
    return text


def build_and_test(build_dir, filters, timeout, target="cfw_unit_tests",
                   bin_rel=UNIT_BIN):
    """Incremental build + filtered test run. Returns
    'killed' | 'survived' | 'invalid' | 'timeout'."""
    b = subprocess.run(
        ["cmake", "--build", build_dir, "--target", target,
         "--parallel"],
        cwd=REPO, capture_output=True, text=True)
    if b.returncode != 0:
        tail = "\n".join((b.stdout + b.stderr).splitlines()[-15:])
        print("    build failed:\n" + "\n".join(
            "      " + l for l in tail.splitlines()))
        return "invalid"
    binpath = os.path.join(build_dir, bin_rel)
    if not filters:
        filters = [None]
    for f in filters:
        cmd = [binpath]
        if f:
            cmd += ["--filter", f]
        try:
            r = subprocess.run(cmd, cwd=REPO, capture_output=True,
                               text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return "timeout"
        if r.returncode != 0:
            # Surface the first failing assertion for triage.
            for line in (r.stdout + r.stderr).splitlines():
                if "assertion failed" in line or "FAIL " in line:
                    print("    killed by: " + line.strip())
                    break
            return "killed"
    return "survived"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=
                                 argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--files", nargs="+", default=DEFAULT_FILES)
    ap.add_argument("--max-per-file", type=int, default=12)
    ap.add_argument("--build-dir", default="build/debug")
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--filter", default=None)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    results = {}
    totals = {"killed": 0, "survived": 0, "invalid": 0, "timeout": 0}

    for rel in args.files:
        path = os.path.join(REPO, rel)
        if not os.path.isfile(path):
            print(f"skip {rel}: not found", file=sys.stderr)
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        sites = mutation_sites(text)
        if not sites:
            print(f"{rel}: no mutation sites")
            continue
        if len(sites) > args.max_per_file:
            # Evenly spaced selection across the file.
            step = len(sites) / args.max_per_file
            sites = [sites[int(i * step)] for i in
                     range(args.max_per_file)]
        print(f"{rel}: {len(sites)} mutants")
        if args.list:
            for off, old, new in sites:
                line = text.count("\n", 0, off) + 1
                print(f"  L{line}: {old} -> {new}")
            continue

        if rel in FILE_ORACLES:
            oracle_specs = FILE_ORACLES[rel]
        else:
            oracle_specs = [("cfw_unit_tests", UNIT_BIN,
                             FILE_FILTERS.get(rel, [None]))]
        file_res = {"killed": 0, "survived": 0, "invalid": 0,
                    "timeout": 0}
        file_build_dir = FILE_BUILD_DIRS.get(rel, args.build_dir)
        for idx, (off, old, new) in enumerate(sites, 1):
            line = text.count("\n", 0, off) + 1
            mutated = text[:off] + new + text[off + len(old):]
            if old in ("&&", "||") or new in ("&&", "||"):
                mutated = repair_logic_parens(mutated, off)
            label = f"{rel}:{line} {old}->{new}"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(mutated)
            verdicts = []
            try:
                for target, bin_rel, oracle_filters in oracle_specs:
                    filters = ([args.filter] if args.filter
                               else oracle_filters)
                    verdicts.append(build_and_test(
                        file_build_dir, filters, args.timeout,
                        target, bin_rel))
            finally:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
            # A mutant is killed if any oracle kills it; invalid only
            # when every oracle's build fails; timeout if no kill but
            # any oracle timed out.
            if "killed" in verdicts:
                verdict = "killed"
            elif all(v == "invalid" for v in verdicts):
                verdict = "invalid"
            elif "timeout" in verdicts:
                verdict = "timeout"
            else:
                verdict = "survived"
            file_res[verdict] += 1
            totals[verdict] += 1
            extra = "" if len(verdicts) == 1 else \
                f" (oracles: {','.join(verdicts)})"
            print(f"  [{idx}/{len(sites)}] {label}: {verdict}{extra}")
        killable = file_res["killed"] + file_res["survived"] + \
            file_res["timeout"]
        rate = (100.0 * (file_res["killed"] + file_res["timeout"]) /
                killable) if killable else 0.0
        print(f"  {rel}: kill rate "
              f"{file_res['killed'] + file_res['timeout']}/{killable} "
              f"({rate:.0f}%) "
              f"[invalid {file_res['invalid']}, "
              f"survived {file_res['survived']}]")
        results[rel] = file_res

    done = totals["killed"] + totals["survived"] + totals["timeout"]
    if done:
        rate = 100.0 * (totals["killed"] + totals["timeout"]) / done
        print(f"TOTAL: {totals['killed'] + totals['timeout']}/{done} "
              f"mutants detected ({rate:.0f}%), "
              f"{totals['survived']} survived, "
              f"{totals['invalid']} invalid")
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"files": results, "totals": totals}, fh, indent=2)


if __name__ == "__main__":
    main()
