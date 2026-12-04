"""Tests for the cfw_analyze static analyzer.

These tests feed small C fixture *strings* through the analyzer. They never
compile, link, or execute any C code; the analyzer is a pure source-text
static analyzer.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir,
                                os.pardir, "tools", "analyzer"))

from cfw_analyze.analyze import Finding  # noqa: E402
from cfw_analyze.baseline import (is_baselined, load_baseline,  # noqa: E402
                                  norm_path, write_baseline)
from cfw_analyze.driver import analyze_file, scan  # noqa: E402
from cfw_analyze.parser import parse_file  # noqa: E402


def analyze(src, config=None):
    """Analyze a single in-memory source file; return finding list."""
    findings, _nfuncs, _npart, err = analyze_file("fixture.c", src,
                                               config or {})
    assert err is None, err
    return sorted(findings, key=lambda f: (f.line, f.rule, f.message))


def rules(findings):
    return sorted({f.rule for f in findings})


def has(findings, rule, confidence=None, line=None):
    for f in findings:
        if f.rule != rule:
            continue
        if confidence is not None and f.confidence != confidence:
            continue
        if line is not None and f.line != line:
            continue
        return f
    return None


class TestUseAfterFree(unittest.TestCase):
    def test_definite_uaf(self):
        src = """
void f(void) {
    int *p = malloc(10);
    free(p);
    p[0] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "USE_AFTER_FREE", "definite", 5))

    def test_safe_no_uaf(self):
        src = """
void f(void) {
    int *p = malloc(10);
    p[0] = 1;
    free(p);
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "USE_AFTER_FREE"))

    def test_branch_possible_uaf(self):
        src = """
void f(int c) {
    int *p = malloc(10);
    if (c) {
        free(p);
    }
    p[0] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "USE_AFTER_FREE", "possible"))

    def test_alias_uaf(self):
        src = """
void f(void) {
    int *p = malloc(10);
    int *q = p;
    free(q);
    p[0] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "USE_AFTER_FREE", "definite"))

    def test_early_return_no_uaf(self):
        src = """
void f(int c) {
    int *p = malloc(10);
    if (c) {
        free(p);
        return;
    }
    p[0] = 1;
    free(p);
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "USE_AFTER_FREE"))

    def test_null_assignment_does_not_repair_alias(self):
        src = """
void f(void) {
    int *p = malloc(10);
    int *q = p;
    free(p);
    p = NULL;
    q[0] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "USE_AFTER_FREE"))


class TestDoubleFree(unittest.TestCase):
    def test_double_free_possible(self):
        # malloc may return NULL; free(NULL) is safe, so 'possible'
        src = """
void f(void) {
    int *p = malloc(10);
    free(p);
    free(p);
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "DOUBLE_FREE", "possible"))

    def test_no_double_free(self):
        src = """
void f(void) {
    int *p = malloc(10);
    int *q = malloc(10);
    free(p);
    free(q);
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "DOUBLE_FREE"))

    def test_free_null_is_safe(self):
        src = """
void f(void) {
    int *p = NULL;
    free(p);
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "DOUBLE_FREE"))


class TestMemoryLeak(unittest.TestCase):
    def test_leak_definite(self):
        src = """
void f(void) {
    int *p = malloc(10);
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "MEMORY_LEAK", "definite"))

    def test_no_leak_when_freed(self):
        src = """
void f(void) {
    int *p = malloc(10);
    free(p);
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "MEMORY_LEAK"))

    def test_no_leak_when_returned(self):
        src = """
int *f(void) {
    int *p = malloc(10);
    return p;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "MEMORY_LEAK"))

    def test_branch_leak_possible(self):
        src = """
void f(int c) {
    int *p = malloc(10);
    if (c) {
        free(p);
    }
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "MEMORY_LEAK", "possible"))


class TestNullDeref(unittest.TestCase):
    def test_definite_null_deref(self):
        src = """
void f(void) {
    int *p = NULL;
    *p = 1;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "NULL_DEREF", "definite"))

    def test_checked_null_ok(self):
        src = """
void f(int *p) {
    if (p == NULL) {
        return;
    }
    *p = 1;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "NULL_DEREF"))

    def test_bang_check_ok(self):
        src = """
void f(int *p) {
    if (!p) {
        return;
    }
    p[0] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "NULL_DEREF"))

    def test_malloc_deref_without_check(self):
        src = """
void f(void) {
    int *p = malloc(10);
    p[0] = 1;
    free(p);
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "NULL_DEREF", "possible"))


class TestBounds(unittest.TestCase):
    def test_fixed_array_oob(self):
        src = """
void f(void) {
    char buf[10];
    buf[20] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "OUT_OF_BOUNDS", "definite"))

    def test_array_in_bounds(self):
        src = """
void f(void) {
    char buf[10];
    buf[9] = 1;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "OUT_OF_BOUNDS"))

    def test_numeric_macro_index_is_constant(self):
        src = """
#define CFW_TEST_INDEX 4
void f(void) {
    char buf[4];
    int i = CFW_TEST_INDEX;
    buf[i] = 0;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "OUT_OF_BOUNDS", "definite"))

    def test_enum_constant_index_is_constant(self):
        src = """
void f(void) {
    enum E { CFW_TEST_A = 4, CFW_TEST_B = CFW_TEST_A + 1 } x = CFW_TEST_B;
    char buf[4];
    buf[x] = 0;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "OUT_OF_BOUNDS", "definite"))


    def test_file_scope_enum_constant_index_is_constant(self):
        src = """
enum E { CFW_TEST_A = 4, CFW_TEST_B = CFW_TEST_A + 1 };
void f(void) {
    char buf[4];
    int i = CFW_TEST_B;
    buf[i] = 0;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "OUT_OF_BOUNDS", "definite"))

    def test_parameter_shadows_file_scope_enum_constant(self):
        src = """
enum E { CFW_TEST_A = 4 };
void f(int CFW_TEST_A) {
    char buf[4];
    int i = CFW_TEST_A;
    buf[i] = 0;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "OUT_OF_BOUNDS"))

    def test_cross_file_enum_constant_shared_by_scan(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "limits.h"), "w") as f:
                f.write("enum Limits { CFW_TEST_LIMIT = 4 };\n")
            with open(os.path.join(td, "use.c"), "w") as f:
                f.write("""
void f(void) {
    char buf[4];
    int i = CFW_TEST_LIMIT;
    buf[i] = 0;
}
""")
            result = scan([td])
        self.assertIsNotNone(has(result.findings, "OUT_OF_BOUNDS",
                                  "definite"))


class TestRealloc(unittest.TestCase):
    def test_realloc_failure_path_leak(self):
        src = """
void f(void) {
    int *p = malloc(10);
    int *q = realloc(p, 20);
    if (q == NULL) {
        return;
    }
    q[0] = 1;
    free(q);
}
"""
        fs = analyze(src)
        # on the failure path p is still live and the function returns
        # without freeing it -> leak; on success q is freed.
        self.assertIsNotNone(has(fs, "MEMORY_LEAK"))

    def test_realloc_use_after_free(self):
        src = """
void f(void) {
    int *p = malloc(10);
    int *q = realloc(p, 20);
    (void)q;
    p[0] = 1;
}
"""
        fs = analyze(src)
        # old object may be freed by realloc on the success path
        self.assertTrue(any(f.rule in ("USE_AFTER_FREE", "DOUBLE_FREE")
                            for f in fs))


class TestProjectWrappers(unittest.TestCase):
    def test_arena_alloc_out_param(self):
        src = """
int f(cfw_arena_t *a) {
    void *p;
    cfw_status_t st = cfw_arena_alloc(a, 64, &p);
    if (st != CFW_OK) {
        return st;
    }
    ((char *)p)[0] = 1;
    return CFW_OK;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "NULL_DEREF"))

    def test_arena_create_modeled(self):
        src = """
cfw_arena_t *f(void) {
    cfw_arena_t *a = cfw_arena_create(4096);
    if (a == NULL) {
        return NULL;
    }
    return a;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "MEMORY_LEAK"))


class TestConfigModels(unittest.TestCase):
    """Project-config modeled APIs: alloc_any (foreign-signature
    allocators), out_borrow (borrowed out-param writers), and the
    --config JSON plumbing in cli.build_config."""

    def test_alloc_any_tracks_leak(self):
        src = """
void *SSL_new(void *m);
void f(void *m) {
    void *ssl = SSL_new(m);
    (void)ssl;
}
"""
        fs = analyze(src, config={"alloc_any": ["SSL_new"]})
        self.assertIsNotNone(has(fs, "MEMORY_LEAK", "definite"))

    def test_out_borrow_not_leak_tracked(self):
        src = """
void SSL_get0_alpn_selected(void *ssl, const unsigned char **out,
                            unsigned int *len);
void f(void *ssl) {
    const unsigned char *data = NULL;
    unsigned int len = 0;
    SSL_get0_alpn_selected(ssl, &data, &len);
    (void)data;
}
"""
        fs = analyze(src, config={"out_borrow": {
            "SSL_get0_alpn_selected": 1}})
        self.assertIsNone(has(fs, "MEMORY_LEAK"))

    def test_out_borrow_clears_null_on_success(self):
        # Modeled out_borrow writer + CFW_OK status check: the
        # surviving path has a non-NULL out-param, so no NULL_DEREF.
        src = """
cfw_status_t grab(void *o, int *out);
void f(void) {
    int *p = NULL;
    if (grab(NULL, &p) != CFW_OK) {
        return;
    }
    *p = 1;
}
"""
        fs = analyze(src, config={"out_borrow": {"grab": 1}})
        self.assertIsNone(has(fs, "NULL_DEREF"))

    def test_build_config_merges_file_and_cli(self):
        import json
        import tempfile
        from cfw_analyze import cli

        class Args:
            pass

        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "m.json")
            with open(cfg, "w") as fh:
                json.dump({"alloc_any": ["A"],
                           "out_borrow": {"B": 1},
                           "defines": ["X=1"]}, fh)
            args = Args()
            args.config = cfg
            args.alloc_fn = args.calloc_fn = args.realloc_fn = []
            args.free_fn = args.borrow_fn = []
            args.out_param = []
            args.define = ["Y=2"]
            config = cli.build_config(args)
        self.assertEqual(config["alloc_any"], ["A"])
        self.assertEqual(config["out_borrow"], {"B": 1})
        self.assertEqual(config["defines"], ["X=1", "Y=2"])


class TestTokenizer(unittest.TestCase):
    def test_comments_and_strings_ignored(self):
        src = r'''
void f(void) {
    // free(p); p[0] = 1; "use after free"
    /* malloc(1); double free(); */
    const char *s = "free(p); /* not a comment */";
    char c = '/';
    (void)s; (void)c;
    int *p = malloc(8);
    free(p);
}
'''
        fs = analyze(src)
        # only the real free exists; no UAF/double-free from comment text
        self.assertIsNone(has(fs, "USE_AFTER_FREE"))
        self.assertIsNone(has(fs, "DOUBLE_FREE"))

    def test_string_with_code_like_content(self):
        src = r'''
void f(void) {
    const char *s = "int *x = malloc(1); free(x); x[0]=0;";
    int *p = malloc(8);
    free(p);
    (void)s;
}
'''
        fs = analyze(src)
        self.assertIsNone(has(fs, "USE_AFTER_FREE"))


class TestParserRobustness(unittest.TestCase):
    def test_partial_function_marked(self):
        # VLA dimension is unsupported -> function marked partial, not
        # silently misanalyzed
        src = """
void f(size_t n) {
    char buf[n];
    buf[0] = 1;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertTrue(any("variably" in p for p in funcs[0].partial))

    def test_resolvable_preprocessor_in_function_not_partial(self):
        src = """
#define CFW_TEST_FEATURE 1
void f(void) {
#if CFW_TEST_FEATURE
    int x = 1;
#else
    int x = 2;
#endif
    (void)x;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("preprocessor" in p for p in funcs[0].partial))

    def test_unknown_preprocessor_branch_is_partial(self):
        src = """
void f(void) {
#if UNKNOWN_ANALYZER_FEATURE > 0
    int x = 1;
#else
    int x = 2;
#endif
    (void)x;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertTrue(any("preprocessor" in p for p in funcs[0].partial))

    def test_if_zero_else_branch_selected(self):
        src = """
#if 0
void bad(void) { }
#else
void good(void) { }
#endif
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual([f.name for f in funcs], ["good"])

    def test_ifndef_not_treated_as_if_expression(self):
        src = """
#ifndef _WIN32
void good(void) { }
#else
void bad(void) { }
#endif
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual([f.name for f in funcs], ["good"])
        self.assertFalse(any("preprocessor" in p for f in funcs
                             for p in f.partial))

    def test_transitive_numeric_macro_array_bound(self):
        src = """
#define CFW_SHA256_DIGEST_SIZE 32u
#define CFW_SIGNED_MAC_LEN CFW_SHA256_DIGEST_SIZE
void f(void) {
    unsigned char mac[CFW_SIGNED_MAC_LEN];
    mac[0] = 0;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("variably" in p for p in funcs[0].partial))

    def test_sizeof_string_array_in_bound(self):
        src = r"""
void f(void) {
    static const char guid[] = "0123456789abcdef0123456789abcdef";
    char material[256 + sizeof(guid) - 1];
    material[0] = 0;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("variably" in p for p in funcs[0].partial))

    def test_function_pointer_declarator_not_partial(self):
        src = """
void f(void) {
    void (*cb)(void) = 0;
    cb = 0;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("function-pointer" in p for p in funcs[0].partial))

    def test_string_macro_adjacent_literal(self):
        src = """
#define CFW_TEST_OUTSIDE_FILE "outside.txt"
int cfw_test_symlink(const char *a, const char *b);
void f(void) {
    (void)cfw_test_symlink("../" CFW_TEST_OUTSIDE_FILE, "link");
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_block_static_assert_and_alignas(self):
        src = """
void f(void) {
    _Static_assert(sizeof(int) == 4, "int size");
    _Alignas(16) char buf[16];
    buf[0] = 0;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(funcs[0].partial)

    def test_integer_constant_macros_and_casts(self):
        src = """
#define CFW_TEST_BLOCK_SIZE ((size_t)32)
#define CFW_TEST_NS INT64_C(1000000000)
void f(void) {
    char buf[CFW_TEST_BLOCK_SIZE];
    unsigned long long ns = CFW_TEST_NS;
    buf[0] = 0;
    (void)ns;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("variably" in p or "parse error" in p
                             for p in funcs[0].partial))

    def test_prefixed_string_literals_parse(self):
        src = r"""
void f(void) {
    const char *a = u8"utf8";
    const char *b = L"wide";
    wchar_t c = U'x';
    (void)a; (void)b; (void)c;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_generic_and_statement_expression_partial_not_parse_error(self):
        src = """
void f(int x) {
    int y = _Generic(x, int: 1, default: 0);
    int z = ({ int a = 1; a; });
    (void)y; (void)z;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertTrue(any("_Generic" in p for p in funcs[0].partial))
        self.assertTrue(any("statement expression" in p
                            for p in funcs[0].partial))
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_asm_and_computed_goto_partial_not_parse_error(self):
        src = """
void *f(void *p) {
    asm volatile ("nop");
    goto *p;
}
void *g(void) {
    void *p = &&done;
    goto *p;
done:
    return 0;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 2)
        self.assertTrue(any("inline assembly" in p for p in funcs[0].partial))
        self.assertTrue(any("computed goto" in p for p in funcs[0].partial))
        self.assertTrue(any("computed goto" in p for p in funcs[1].partial))
        self.assertFalse(any("parse error" in p
                             for f in funcs for p in f.partial))

    def test_va_arg_type_operand_not_parse_error(self):
        src = """
void f(va_list ap) {
    va_list aq;
    int n = va_arg(ap, int);
    char *s = va_arg(ap, char *);
    va_copy(aq, ap);
    va_end(aq);
    (void)n; (void)s;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_va_arg_pointer_may_be_null(self):
        src = """
void f(va_list ap) {
    char *p = va_arg(ap, char *);
    p[0] = 0;
}
"""
        fs = analyze(src)
        self.assertIsNotNone(has(fs, "NULL_DEREF", "possible"))

    def test_va_arg_pointer_check_ok(self):
        src = """
void f(va_list ap) {
    char *p = va_arg(ap, char *);
    if (p == NULL) {
        return;
    }
    p[0] = 0;
}
"""
        fs = analyze(src)
        self.assertIsNone(has(fs, "NULL_DEREF"))

    def test_block_typedef_cast_not_parse_error(self):
        src = """
void f(void) {
    typedef int myint;
    typedef int *myint_p;
    myint x = (myint)1;
    myint_p p = (myint_p)0;
    (void)x; (void)p;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_block_function_prototype_not_parse_error(self):
        src = """
void f(void) {
    int g(int);
    extern int h(const char *);
    int x, i = g(1);
    (void)h("x");
    (void)x; (void)i;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_declaration_attributes_not_parse_error(self):
        src = """
void f(void) {
    int x __attribute__((unused)) = 0;
    __declspec(deprecated) int y = 1;
    (void)x; (void)y;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_parenthesized_and_pointer_to_array_declarators(self):
        src = """
void f(void) {
    int (x) = 1;
    int ((y)) = 2;
    int (*p)[4];
    int (*(*pp))(void);
    (void)x; (void)y; (void)p; (void)pp;
}
"""
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))

    def test_switch_break_is_not_loop_break(self):
        src = """
int f(int x) {
    switch (x) {
    case 0:
        break;
    default:
        break;
    }
    return 0;
}
"""
        _findings, nfuncs, npart, err = analyze_file("fixture.c", src, {})
        self.assertIsNone(err)
        self.assertEqual(nfuncs, 1)
        self.assertEqual(npart, 0)

    def test_constructs_parse_without_error(self):
        # casts, compound literals, comma exprs, adjacent strings,
        # function-pointer params, switch/goto
        src = r'''
typedef int (*cb_t)(void *);
void f(const void *data, size_t n, cb_t cb) {
    const unsigned char *p = (const unsigned char *)data;
    cfw_span_t s = (cfw_span_t){0};
    int eq = 0;
    if ((eq = 0, p != NULL) && n > 0) {
        const char *msg = "a"
                          "b";
        switch (n) {
        case 1:
            goto done;
        default:
            break;
        }
        cb(&s);
    }
done:
    ;
}
'''
        funcs = parse_file("fixture.c", src)
        self.assertEqual(len(funcs), 1)
        self.assertFalse(any("parse error" in p for p in funcs[0].partial))


class TestBaseline(unittest.TestCase):
    def _finding(self, file="src/cfw/x.c", line=10, rule="NULL_DEREF"):
        return Finding(rule=rule, severity="warning",
                       confidence="possible", file=file, line=line,
                       col=1, message="m")

    def _baseline_file(self, text):
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_line_entry_suppresses_all_rules(self):
        path = self._baseline_file("src/cfw/x.c:10  # reason\n")
        bl = load_baseline(path)
        self.assertTrue(is_baselined(self._finding(), bl))
        self.assertTrue(is_baselined(self._finding(rule="OTHER"), bl))
        self.assertFalse(is_baselined(self._finding(line=11), bl))
        self.assertFalse(is_baselined(self._finding(file="src/cfw/y.c"),
                                      bl))

    def test_rule_entry_suppresses_only_that_rule(self):
        path = self._baseline_file("src/cfw/x.c:10:NULL_DEREF\n")
        bl = load_baseline(path)
        self.assertTrue(is_baselined(self._finding(), bl))
        self.assertFalse(is_baselined(self._finding(rule="OTHER"), bl))

    def test_comments_and_blanks_ignored(self):
        path = self._baseline_file(
            "# header comment\n\n   \nsrc/cfw/x.c:10:RULE # trailing\n")
        bl = load_baseline(path)
        self.assertTrue(is_baselined(self._finding(rule="RULE"), bl))
        self.assertFalse(is_baselined(self._finding(), bl))

    def test_path_normalization(self):
        self.assertEqual(norm_path("../../src/cfw/x.c"), "src/cfw/x.c")
        self.assertEqual(norm_path("./src/cfw/x.c"), "src/cfw/x.c")
        path = self._baseline_file("src/cfw/x.c:10\n")
        bl = load_baseline(path)
        self.assertTrue(is_baselined(
            self._finding(file="../../src/cfw/x.c"), bl))

    def test_write_roundtrip(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        self.addCleanup(os.unlink, path)
        f = self._finding()
        write_baseline(path, [f])
        bl = load_baseline(path)
        self.assertTrue(is_baselined(f, bl))


class TestSuppressions(unittest.TestCase):
    """cfw_analyze: ignore directives — applied by scan(), not
    analyze_file(), since they are a per-file source concern."""

    _NULL_DEREF = """
void f(void) {
    int *p = NULL;
%s
}
"""

    def _scan_src(self, src):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "fixture.c")
            with open(path, "w") as fh:
                fh.write(src)
            return scan([path])

    def test_own_line_directive_suppresses_next_line(self):
        src = self._NULL_DEREF % (
            "    /* cfw_analyze: ignore NULL_DEREF — test fixture */\n"
            "    *p = 1;")
        result = self._scan_src(src)
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.suppressed), 1)
        _f, reason, _path = result.suppressed[0]
        self.assertIn("test fixture", reason)

    def test_trailing_directive_suppresses_same_line(self):
        src = self._NULL_DEREF % (
            "    *p = 1;  /* cfw_analyze: ignore NULL_DEREF — why */")
        result = self._scan_src(src)
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.suppressed), 1)

    def test_line_comment_directive(self):
        src = self._NULL_DEREF % (
            "    // cfw_analyze: ignore NULL_DEREF - why not\n"
            "    *p = 1;")
        result = self._scan_src(src)
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.suppressed), 1)

    def test_wrong_rule_does_not_suppress(self):
        src = self._NULL_DEREF % (
            "    /* cfw_analyze: ignore MEMORY_LEAK — wrong rule */\n"
            "    *p = 1;")
        result = self._scan_src(src)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule, "NULL_DEREF")
        self.assertEqual(result.suppressed, [])

    def test_all_rule_suppresses_any(self):
        src = self._NULL_DEREF % (
            "    /* cfw_analyze: ignore all — blanket fixture */\n"
            "    *p = 1;")
        result = self._scan_src(src)
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.suppressed), 1)

    def test_missing_reason_is_malformed_and_keeps_finding(self):
        src = self._NULL_DEREF % (
            "    /* cfw_analyze: ignore NULL_DEREF */\n"
            "    *p = 1;")
        result = self._scan_src(src)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.suppressed), 0)
        self.assertEqual(len(result.suppression_warnings), 1)
        self.assertIn("needs a reason", result.suppression_warnings[0])

    def test_directive_does_not_reach_two_lines_down(self):
        src = self._NULL_DEREF % (
            "    /* cfw_analyze: ignore NULL_DEREF — too far */\n"
            "    int unused;\n"
            "    *p = 1;")
        result = self._scan_src(src)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.suppressed, [])


class TestInterprocedural(unittest.TestCase):
    """Depth-1 summaries: uniquely-named functions contribute
    'may release arg N' and 'returns pointer' facts that callers
    consume as models."""

    def _scan_files(self, files):
        with tempfile.TemporaryDirectory() as td:
            paths = []
            for name, src in files.items():
                path = os.path.join(td, name)
                with open(path, "w") as fh:
                    fh.write(src)
                paths.append(path)
            return scan(paths)

    def test_callee_free_param_marks_may_freed(self):
        result = self._scan_files({"fixture.c": """
static void kill(int *p) {
    free(p);
}
void f(void) {
    int *x = malloc(4);
    kill(x);
    x[0] = 1;
}
"""})
        self.assertIsNotNone(has(result.findings, "USE_AFTER_FREE",
                                  "possible"))

    def test_callee_not_freeing_leaves_live(self):
        result = self._scan_files({"fixture.c": """
static void keep(int *p) {
    (void)p;
}
void f(void) {
    int *x = malloc(4);
    keep(x);
    x[0] = 1;
    free(x);
}
"""})
        self.assertIsNone(has(result.findings, "USE_AFTER_FREE"))
        self.assertIsNone(has(result.findings, "MEMORY_LEAK"))

    def test_returns_nullable_pointer_flagged(self):
        result = self._scan_files({"fixture.c": """
void *mk(int fail) {
    if (fail) {
        return NULL;
    }
    return malloc(4);
}
void g(void) {
    int *p = mk(0);
    *p = 1;
}
"""})
        self.assertIsNotNone(has(result.findings, "NULL_DEREF",
                                  "possible"))

    def test_returns_nonnull_pointer_not_flagged(self):
        result = self._scan_files({"fixture.c": """
int storage;
int *addr_of(void) {
    return &storage;
}
void g(void) {
    int *p = addr_of();
    *p = 1;
}
"""})
        self.assertIsNone(has(result.findings, "NULL_DEREF"))

    def test_same_name_functions_get_no_summary(self):
        # 'dup' is defined in both files: cannot tell which the caller
        # resolves to, so no frees-arg summary is applied.
        result = self._scan_files({
            "a.c": """
void dup(int *p) {
    free(p);
}
""",
            "b.c": """
void dup(int *p) {
    (void)p;
}
""",
            "c.c": """
void dup(int *p);
void f(void) {
    int *x = malloc(4);
    dup(x);
    x[0] = 1;
    free(x);
}
"""})
        self.assertIsNone(has(result.findings, "USE_AFTER_FREE"))

    def test_transitive_free_through_wrapper(self):
        # kill2 only forwards p to kill; the fixpoint must propagate
        # kill's frees-arg fact into kill2's summary.
        result = self._scan_files({"fixture.c": """
static void kill(int *p) {
    free(p);
}
static void kill2(int *p) {
    kill(p);
}
void f(void) {
    int *x = malloc(4);
    kill2(x);
    x[0] = 1;
}
"""})
        self.assertIsNotNone(has(result.findings, "USE_AFTER_FREE",
                                  "possible"))

    def test_aliased_param_free_recorded(self):
        # q = p; free(q) must record a may-free of param p so the
        # caller-side summary still flags use-after-free.
        result = self._scan_files({"fixture.c": """
static void kill(int *p) {
    int *q = p;
    free(q);
}
void f(void) {
    int *x = malloc(4);
    kill(x);
    x[0] = 1;
}
"""})
        self.assertIsNotNone(has(result.findings, "USE_AFTER_FREE",
                                  "possible"))

    def test_returns_through_wrapper_keeps_nullness(self):
        result = self._scan_files({"fixture.c": """
void *mk(int fail) {
    if (fail) {
        return NULL;
    }
    return malloc(4);
}
void *wrap(int fail) {
    return mk(fail);
}
void g(void) {
    int *p = wrap(0);
    *p = 1;
}
"""})
        self.assertIsNotNone(has(result.findings, "NULL_DEREF",
                                  "possible"))

    def test_returns_fresh_alloc_tracks_leak(self):
        # mk returns the malloc result directly: the caller's object
        # is leak-tracked, so dropping it is a definite leak.
        result = self._scan_files({"fixture.c": """
void *mk(void) {
    return malloc(8);
}
void g(void) {
    int *p = mk();
    (void)p;
}
"""})
        self.assertIsNotNone(has(result.findings, "MEMORY_LEAK",
                                  "definite"))

    def test_returns_borrowed_ptr_not_leak_tracked(self):
        # mk returns its parameter on one path: not a fresh
        # allocation, so no caller-side object is created.
        result = self._scan_files({"fixture.c": """
int *mk(int *p, int fail) {
    if (fail) {
        return malloc(8);
    }
    return p;
}
void g(int *q) {
    int *p = mk(q, 0);
    (void)p;
}
"""})
        self.assertIsNone(has(result.findings, "MEMORY_LEAK"))

    def test_int_return_gets_no_pointer_summary(self):
        result = self._scan_files({"fixture.c": """
int add(int a, int b) {
    return a + b;
}
void g(void) {
    int *p = (int *)(long)add(1, 2);
    (void)p;
}
"""})
        self.assertIsNone(has(result.findings, "NULL_DEREF"))


if __name__ == "__main__":
    unittest.main()
