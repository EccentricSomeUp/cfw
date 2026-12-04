"""Scan driver: file discovery, two-pass typedef collection, per-function
analysis, and result aggregation."""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field

from .analyze import FunctionAnalyzer, Finding
from .cfg import CFGBuilder
from .lexer import tokenize
from .parser import (collect_enum_constants, collect_macro_definitions,
                     collect_typedefs, filter_tokens, parse_file,
                     resolve_numeric_macros)
from .suppress import apply_suppressions, parse_suppressions

C_EXTENSIONS = (".c", ".h")

DEFAULT_EXCLUDES = {
    "build", "build-*", ".git", ".hg", ".svn", "node_modules", "vendor",
    "vendored", "third_party", "third-party", "out", ".venv", "venv",
    "__pycache__", ".idea", ".vscode", "cmake-build-*",
}


@dataclass
class FileResult:
    path: str
    functions: int = 0
    partial: int = 0
    skipped: str = ""
    error: str = ""


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    files: list = field(default_factory=list)          # FileResult
    functions_analyzed: int = 0
    functions_partial: int = 0
    files_skipped: int = 0
    # (finding, reason) pairs removed by cfw_analyze: ignore directives,
    # and "path:line: ..." warnings for malformed directives.
    suppressed: list = field(default_factory=list)
    suppression_warnings: list = field(default_factory=list)


def _excluded(path, excludes):
    parts = set(os.path.normpath(path).split(os.sep))
    return bool(parts & excludes)


def collect_files(paths, recursive=True, excludes=None, include=None):
    """Return (files, skipped_dirs). Paths may be files or directories."""
    excludes = set(excludes if excludes is not None else DEFAULT_EXCLUDES)
    files = []
    skipped = []
    for p in paths:
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs
                                 if d not in excludes
                                 and not _excluded(os.path.join(root, d),
                                                   excludes))
                for d in list(dirs):
                    if _excluded(os.path.join(root, d), excludes):
                        skipped.append(os.path.join(root, d))
                for name in sorted(names):
                    if not name.endswith(C_EXTENSIONS):
                        continue
                    fp = os.path.join(root, name)
                    if _excluded(fp, excludes):
                        skipped.append(fp)
                        continue
                    files.append(fp)
        else:
            skipped.append(p)
    # de-dup, stable order
    seen = set()
    out = []
    for f in files:
        ap = os.path.abspath(f)
        if ap not in seen:
            seen.add(ap)
            out.append(f)
    return out, skipped


def parse_source(path, text, config):
    return parse_file(path, text, extra_typedefs=config.get("typedefs",
                                                            ()),
                      extra_macros=config.get("numeric_macros", ()),
                      extra_defines=config.get("defines", ()),
                      extra_enum_constants=config.get("enum_constants",
                                                      ()))


def _analyze_func(func, findings, config):
    """Analyze one parsed function. Returns (n_partial, analyzer)."""
    builder = CFGBuilder(func)
    exit_id = builder.new_node(("exit", 0))
    try:
        entry, nodes = builder.build(func.body, exit_id)
    except Exception:
        return 1, None
    analyzer = FunctionAnalyzer(func, findings, config)
    analyzer.analyze(entry, nodes, exit_id,
                     loop_heads=builder.loop_heads)
    partial = 1 if (builder.partial or func.partial) else 0
    return partial, analyzer


def analyze_funcs(funcs, config):
    """Analyze pre-parsed functions. Returns (findings, n_partial)."""
    findings = set()
    n_partial = 0
    for func in funcs:
        part, _analyzer = _analyze_func(func, findings, config)
        n_partial += part
    return findings, n_partial


def analyze_file(path, text, config):
    """Analyze one file's text. Returns (findings, n_funcs, n_partial,
    error_or_None)."""
    funcs = parse_source(path, text, config)
    findings, n_partial = analyze_funcs(funcs, config)
    return findings, len(funcs), n_partial, None


def scan(paths, config=None, recursive=True, excludes=None,
         collect_typedefs_first=True, include_generated=False):
    """Full scan. Returns ScanResult."""
    config = config or {}
    files, skipped = collect_files(paths, recursive=recursive,
                                   excludes=excludes)
    if include_generated:
        files.extend(sorted(glob.glob(
            os.path.join("build", "*", "include", "cfw", "*.h"))))
    result = ScanResult(files_skipped=len(skipped))

    # pass 1: collect typedef names and macro definitions across all files,
    # then resolve numeric constants once so transitive/cross-file references
    # work regardless of file order.
    typedefs = set()
    macro_definitions = {}
    sources = {}
    tokenized = {}
    for fp in files:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            result.files.append(FileResult(fp, error=str(e)))
            continue
        sources[fp] = text
        if collect_typedefs_first:
            try:
                tokens = tokenize(text)
                tokenized[fp] = tokens
                typedefs |= collect_typedefs(tokens)
                macro_definitions.update(collect_macro_definitions(tokens))
            except Exception:
                pass
    config = dict(config)
    config["typedefs"] = typedefs
    config["numeric_macros"] = resolve_numeric_macros(macro_definitions)
    if collect_typedefs_first:
        enum_constants = {}
        for fp, tokens in tokenized.items():
            try:
                active, _ = filter_tokens(
                    tokens, typedefs, config["numeric_macros"],
                    extra_defines=config.get("defines"))
                enum_constants.update(collect_enum_constants(
                    active, typedefs, config["numeric_macros"]))
            except Exception:
                pass
        config["enum_constants"] = enum_constants

    # Parse every file once so interprocedural summaries can be built
    # across the whole scan before findings are collected.
    parsed = {}
    for fp, text in sources.items():
        norm = fp.replace(os.sep, "/")
        if include_generated and norm.startswith("build/"):
            continue
        try:
            parsed[fp] = parse_source(fp, text, config)
        except Exception as e:
            result.files.append(FileResult(fp, error=f"{type(e).__name__}: {e}"))
            continue

    # Interprocedural summaries: iterate a throwaway analysis per
    # uniquely-named function until the summary set stops growing.
    # Facts are monotone — "may release arg N" propagates through
    # forwarding calls via _apply_summary's transitive recording, and
    # pointer-return kinds propagate through `return f(...)` — so the
    # loop reaches a fixpoint quickly; the cap is only a safety net.
    # Unique names only — same-name definitions in different
    # translation units are distinct functions (typically static) and
    # cannot be told apart, so they get no summary rather than a
    # wrong one.
    name_counts = {}
    for funcs in parsed.values():
        for func in funcs:
            name_counts[func.name] = name_counts.get(func.name, 0) + 1
    summaries = {}
    for _round in range(8):
        extract_config = dict(config)
        extract_config["summaries"] = summaries
        new_summaries = {}
        for funcs in parsed.values():
            for func in funcs:
                if name_counts.get(func.name, 0) != 1:
                    continue
                _part, analyzer = _analyze_func(func, set(),
                                              extract_config)
                if analyzer is None:
                    continue
                frees = frozenset(analyzer._sum_frees)
                # return kind: 0 = no pointer return, 1 = pointer
                # return that cannot yield NULL on any path the
                # analyzer saw, 2 = pointer return that may yield
                # NULL.
                ret_kind = 0
                if analyzer._sum_ret_ptr:
                    ret_kind = 2 if (analyzer._sum_ret_null or
                                     analyzer._sum_ret_unknown) else 1
                ret_alloc = analyzer._sum_ret_alloc and \
                    not analyzer._sum_ret_nonalloc
                if frees or ret_kind:
                    new_summaries[func.name] = (frees, ret_kind,
                                                ret_alloc)
        if new_summaries == summaries:
            break
        summaries = new_summaries

    config = dict(config)
    config["summaries"] = summaries

    all_findings = set()
    for fp, funcs in parsed.items():
        try:
            findings, npart = analyze_funcs(funcs, config)
        except Exception as e:
            result.files.append(FileResult(fp, error=f"{type(e).__name__}: {e}"))
            continue
        text = sources[fp]
        directives, malformed = parse_suppressions(text)
        for mline, raw in malformed:
            result.suppression_warnings.append(
                f"{fp}:{mline}: cfw_analyze ignore directive needs a "
                f"reason: {raw}")
        if directives:
            findings, suppressed = apply_suppressions(
                findings, directives)
            result.suppressed.extend(
                (f, reason, fp) for f, reason in suppressed)
        nfunc = len(funcs)
        fr = FileResult(fp, functions=nfunc, partial=npart)
        result.files.append(fr)
        all_findings.update(findings)
        result.functions_analyzed += nfunc - npart
        result.functions_partial += npart
    result.findings = sorted(
        all_findings,
        key=lambda f: (f.file, f.line, f.col, f.rule, f.message))
    return result
