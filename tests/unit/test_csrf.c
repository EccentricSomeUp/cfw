/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static cfw_strview_t cfw_test_sv(const char *text)
{
    cfw_strview_t view = {NULL, 0};
    cfw_strview_init(&view, text, strlen(text));
    return view;
}

static int test_csrf_issue_verify(void)
{
    static const char key[] = "csrf-test-key";
    static const char ctx[] = "session-subject-123";
    char token[1024];
    char token2[1024];
    cfw_strview_t tv = {NULL, 0};
    cfw_strview_t tv2 = {NULL, 0};
    cfw_strview_t cv = cfw_test_sv(ctx);
    size_t written = 0;
    int64_t now = 1700000000;

    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 300,
                                     token, sizeof(token), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(strncmp(token, "v1.", 3) == 0);
    cfw_strview_init(&tv, token, written);
    tv2 = tv;

    /* Happy path: identical cookie/header tokens, matching context. */
    CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &tv, &tv2, &cv,
                                      now + 10),
                       CFW_OK);

    /* Second issuance differs (fresh nonce). */
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 300,
                                     token2, sizeof(token2), &written),
                       CFW_OK);
    cfw_strview_init(&tv2, token2, written);
    CFW_TEST_ASSERT_TRUE(strcmp(token, token2) != 0);

    /* Wrong key. */
    {
        static const char bad_key[] = "wrong";
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(bad_key, sizeof(bad_key) - 1, &tv,
                                          &tv, &cv, now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Expired. */
    CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &tv, &tv, &cv,
                                      now + 301),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Context mismatch. */
    {
        cfw_strview_t other = cfw_test_sv("other-session");
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &tv, &tv,
                                          &other, now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Empty context works symmetrically. */
    {
        cfw_strview_t empty = cfw_test_sv("");
        char etoken[1024];
        cfw_strview_t etv = {NULL, 0};
        size_t ew = 0;
        CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &empty, now,
                                         60, etoken, sizeof(etoken), &ew),
                           CFW_OK);
        cfw_strview_init(&etv, etoken, ew);
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &etv, &etv,
                                          &empty, now),
                           CFW_OK);
        /* ...but not against a nonempty context. */
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &etv, &etv,
                                          &cv, now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    return 0;
}

static int test_csrf_double_submit_mismatch(void)
{
    static const char key[] = "csrf-test-key";
    static const char ctx[] = "sess";
    char token_a[1024];
    char token_b[1024];
    cfw_strview_t a = {NULL, 0};
    cfw_strview_t b = {NULL, 0};
    cfw_strview_t cv = cfw_test_sv(ctx);
    size_t wa = 0;
    size_t wb = 0;
    int64_t now = 1700000000;

    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 300,
                                     token_a, sizeof(token_a), &wa),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 300,
                                     token_b, sizeof(token_b), &wb),
                       CFW_OK);
    cfw_strview_init(&a, token_a, wa);
    cfw_strview_init(&b, token_b, wb);

    /* Different tokens in cookie vs header must fail even though both
     * are individually valid. */
    CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &a, &b, &cv,
                                      now),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Truncated header token. */
    {
        cfw_strview_t trunc = a;
        trunc.size -= 1;
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &a, &trunc,
                                          &cv, now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Garbage tokens. */
    {
        cfw_strview_t junk = cfw_test_sv("junk");
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &junk, &junk,
                                          &cv, now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    return 0;
}

static int test_csrf_issue_validation(void)
{
    static const char key[] = "csrf-test-key";
    cfw_strview_t cv = cfw_test_sv("ctx");
    char out[2048];
    char big[CFW_CSRF_MAX_CONTEXT + 1];
    cfw_strview_t bv = {NULL, 0};
    int64_t now = 1700000000;

    memset(big, 'z', sizeof(big));
    cfw_strview_init(&bv, big, sizeof(big));

    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 0,
                                     out, sizeof(out), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, -5,
                                     out, sizeof(out), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &bv, now, 60,
                                     out, sizeof(out), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_csrf_token_bound(sizeof(big)), SIZE_MAX);
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv,
                                     INT64_MAX - 10, 100, out, sizeof(out),
                                     NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, NULL, now, 60,
                                     out, sizeof(out), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 60,
                                     out, 4, NULL),
                       CFW_ERROR_OVERFLOW);

    /* Max-size context round-trips. */
    {
        char exact[CFW_CSRF_MAX_CONTEXT];
        char token[4096];
        unsigned char dec[512];
        cfw_strview_t ev = {NULL, 0};
        cfw_strview_t tv = {NULL, 0};
        size_t w = 0;
        memset(exact, 'q', sizeof(exact));
        cfw_strview_init(&ev, exact, sizeof(exact));
        CFW_TEST_ASSERT_TRUE(cfw_csrf_token_bound(sizeof(exact)) != SIZE_MAX);
        CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &ev, now, 60,
                                         token, sizeof(token), &w),
                           CFW_OK);
        cfw_strview_init(&tv, token, w);
        /* verify uses its own internal decode buffer; success proves
         * the max context fits. */
        CFW_TEST_ASSERT_EQ(cfw_csrf_verify(key, sizeof(key) - 1, &tv, &tv,
                                          &ev, now),
                           CFW_OK);
        (void)dec;
    }
    return 0;
}

static int test_csrf_cookie_helpers(void)
{
    static const char key[] = "csrf-test-key";
    static const char ctx[] = "sess";
    char token[1024];
    char cookie[4096];
    cfw_cookie_t attrs;
    cfw_strview_t tv = {NULL, 0};
    cfw_strview_t cv = cfw_test_sv(ctx);
    size_t w = 0;
    size_t cw = 0;
    int64_t now = 1700000000;

    memset(&attrs, 0, sizeof(attrs));
    attrs.name = cfw_test_sv("csrf_token");
    attrs.path = cfw_test_sv("/");
    attrs.secure = 1;
    attrs.samesite = CFW_COOKIE_SAMESITE_STRICT;
    /* HttpOnly deliberately left 0: JS must read the token. */

    CFW_TEST_ASSERT_EQ(cfw_csrf_issue(key, sizeof(key) - 1, &cv, now, 300,
                                     token, sizeof(token), &w),
                       CFW_OK);
    cfw_strview_init(&tv, token, w);

    CFW_TEST_ASSERT_EQ(cfw_csrf_cookie_set(&attrs, &tv, cookie,
                                          sizeof(cookie), &cw),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "csrf_token=") == cookie);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "SameSite=Strict") != NULL);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "Secure") != NULL);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "HttpOnly") == NULL);

    cw = 0;
    CFW_TEST_ASSERT_EQ(cfw_csrf_cookie_clear(&attrs, cookie, sizeof(cookie),
                                            &cw),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "Max-Age=0") != NULL);

    CFW_TEST_ASSERT_EQ(cfw_csrf_cookie_set(NULL, &tv, cookie,
                                          sizeof(cookie), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

const cfw_test_case cfw_test_csrf_cases[] = {
    {"csrf_issue_verify", test_csrf_issue_verify},
    {"csrf_double_submit_mismatch", test_csrf_double_submit_mismatch},
    {"csrf_issue_validation", test_csrf_issue_validation},
    {"csrf_cookie_helpers", test_csrf_cookie_helpers},
    {NULL, NULL},
};
