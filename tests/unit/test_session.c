/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static cfw_strview_t cfw_test_sv_n(const void *data, size_t size)
{
    cfw_strview_t view = {NULL, 0};
    cfw_strview_init(&view, data, size);
    return view;
}

static cfw_strview_t cfw_test_sv(const char *text)
{
    return cfw_test_sv_n(text, strlen(text));
}

static int test_session_roundtrip(void)
{
    static const char key[] = "session-test-key";
    static const char subject[] = "user-42";
    char token[2048];
    unsigned char payload[1200];
    cfw_session_claims_t claims;
    cfw_session_claims_t out = {0, {NULL, 0}};
    cfw_strview_t tv = {NULL, 0};
    size_t written = 0;
    int64_t now = 1700000000;

    claims.expires_unix = now + 3600;
    claims.subject = cfw_test_sv(subject);

    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims, token,
                                         sizeof(token), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(strncmp(token, "v1.", 3) == 0);
    CFW_TEST_ASSERT_EQ(strlen(token), written);

    cfw_strview_init(&tv, token, written);
    CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &tv, payload,
                                         sizeof(payload), &out, now),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(out.expires_unix, claims.expires_unix);
    CFW_TEST_ASSERT_EQ(out.subject.size, strlen(subject));
    CFW_TEST_ASSERT_TRUE(memcmp(out.subject.data, subject,
                                out.subject.size) == 0);
    return 0;
}

static int test_session_decode_rejections(void)
{
    static const char key[] = "session-test-key";
    static const char other_key[] = "other-key";
    static const char subject[] = "user-42";
    char token[2048];
    unsigned char payload[1200];
    cfw_session_claims_t claims;
    cfw_session_claims_t out = {0, {NULL, 0}};
    cfw_strview_t tv = {NULL, 0};
    size_t written = 0;
    int64_t now = 1700000000;

    claims.expires_unix = now + 3600;
    claims.subject = cfw_test_sv(subject);
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims, token,
                                         sizeof(token), &written),
                       CFW_OK);
    cfw_strview_init(&tv, token, written);

    /* Wrong key. */
    CFW_TEST_ASSERT_EQ(cfw_session_decode(other_key, sizeof(other_key) - 1,
                                         &tv, payload, sizeof(payload),
                                         &out, now),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Expired: now >= expires. */
    CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &tv, payload,
                                         sizeof(payload), &out,
                                         claims.expires_unix),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Tampered token. */
    {
        char bad[2048];
        cfw_strview_t btv = {NULL, 0};
        memcpy(bad, token, written + 1);
        bad[written / 2] = (bad[written / 2] == 'A') ? 'B' : 'A';
        cfw_strview_init(&btv, bad, written);
        CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &btv,
                                             payload, sizeof(payload), &out,
                                             now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Garbage input. */
    cfw_strview_init(&tv, "not-a-token", 11);
    CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &tv, payload,
                                         sizeof(payload), &out, now),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Signed envelope with a non-canonical payload (too short). */
    {
        char raw[256];
        unsigned char tiny[4] = {1, 2, 3, 4};
        cfw_strview_t rtv = {NULL, 0};
        size_t rwritten = 0;
        CFW_TEST_ASSERT_EQ(cfw_signed_encode(key, sizeof(key) - 1, tiny,
                                             sizeof(tiny), raw, sizeof(raw),
                                             &rwritten),
                           CFW_OK);
        cfw_strview_init(&rtv, raw, rwritten);
        CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &rtv,
                                             payload, sizeof(payload), &out,
                                             now),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Payload buffer too small. */
    {
        cfw_session_claims_t claims2 = claims;
        char token2[2048];
        cfw_strview_t tv2 = {NULL, 0};
        size_t w2 = 0;
        CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims2,
                                             token2, sizeof(token2), &w2),
                           CFW_OK);
        cfw_strview_init(&tv2, token2, w2);
        CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &tv2,
                                             payload, 5, &out, now),
                           CFW_ERROR_OVERFLOW);
    }
    return 0;
}

static int test_session_subject_bounds(void)
{
    static const char key[] = "session-test-key";
    char token[4096];
    unsigned char payload[1300];
    cfw_session_claims_t claims;
    cfw_session_claims_t out = {0, {NULL, 0}};
    cfw_strview_t tv = {NULL, 0};
    size_t written = 0;
    int64_t now = 1700000000;
    char big[CFW_SESSION_MAX_SUBJECT + 1];
    char exact[CFW_SESSION_MAX_SUBJECT];

    claims.expires_unix = now + 60;

    memset(big, 'x', sizeof(big));
    claims.subject = cfw_test_sv_n(big, sizeof(big));
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims,
                                         token, sizeof(token), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_session_token_bound(sizeof(big)), SIZE_MAX);

    memset(exact, 'y', sizeof(exact));
    claims.subject = cfw_test_sv_n(exact, sizeof(exact));
    CFW_TEST_ASSERT_TRUE(cfw_session_token_bound(sizeof(exact)) != SIZE_MAX);
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims,
                                         token, sizeof(token), &written),
                       CFW_OK);
    cfw_strview_init(&tv, token, written);
    CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &tv, payload,
                                         sizeof(payload), &out, now),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(out.subject.size, CFW_SESSION_MAX_SUBJECT);

    /* Empty subject is allowed. */
    claims.subject = cfw_test_sv("");
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims,
                                         token, sizeof(token), &written),
                       CFW_OK);
    cfw_strview_init(&tv, token, written);
    CFW_TEST_ASSERT_EQ(cfw_session_decode(key, sizeof(key) - 1, &tv, payload,
                                         sizeof(payload), &out, now),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(out.subject.size, 0);

    /* Argument validation. */
    CFW_TEST_ASSERT_EQ(cfw_session_encode(NULL, 0, NULL, token,
                                         sizeof(token), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    claims.expires_unix = 0;
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims,
                                         token, sizeof(token), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    claims.expires_unix = now + 60;
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims,
                                         token, 8, NULL),
                       CFW_ERROR_OVERFLOW);
    return 0;
}

static int test_session_id_generate(void)
{
    char a[64];
    char b[64];

    CFW_TEST_ASSERT_EQ(cfw_session_id_generate(a, sizeof(a)), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_session_id_generate(b, sizeof(b)), CFW_OK);
    CFW_TEST_ASSERT_EQ(strlen(a), CFW_SESSION_ID_HEX_LEN);
    CFW_TEST_ASSERT_TRUE(memcmp(a, b, CFW_SESSION_ID_HEX_LEN) != 0);
    {
        size_t i;
        for (i = 0; i < CFW_SESSION_ID_HEX_LEN; ++i) {
            char c = a[i];
            CFW_TEST_ASSERT_TRUE((c >= '0' && c <= '9') ||
                                 (c >= 'a' && c <= 'f'));
        }
    }
    CFW_TEST_ASSERT_EQ(cfw_session_id_generate(a, 8), CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(cfw_session_id_generate(NULL, 64),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_session_cookie_set_clear(void)
{
    static const char key[] = "session-test-key";
    static const char subject[] = "user-42";
    cfw_session_claims_t claims;
    char token[2048];
    char cookie[4096];
    cfw_cookie_t attrs;
    cfw_strview_t tv = {NULL, 0};
    size_t written = 0;
    size_t cwritten = 0;
    int64_t now = 1700000000;

    memset(&attrs, 0, sizeof(attrs));
    attrs.name = cfw_test_sv("__Host-session");
    attrs.path = cfw_test_sv("/");
    attrs.secure = 1;
    attrs.httponly = 1;
    attrs.samesite = CFW_COOKIE_SAMESITE_LAX;
    attrs.max_age_seconds = 3600;

    claims.expires_unix = now + 3600;
    claims.subject = cfw_test_sv(subject);
    CFW_TEST_ASSERT_EQ(cfw_session_encode(key, sizeof(key) - 1, &claims,
                                         token, sizeof(token), &written),
                       CFW_OK);
    cfw_strview_init(&tv, token, written);

    CFW_TEST_ASSERT_EQ(cfw_session_cookie_set(&attrs, &tv, cookie,
                                             sizeof(cookie), &cwritten),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(cwritten != 0);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "__Host-session=") == cookie);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "Secure") != NULL);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "HttpOnly") != NULL);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "SameSite=Lax") != NULL);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "Max-Age=3600") != NULL);

    /* Clear emits an expired cookie. */
    cwritten = 0;
    CFW_TEST_ASSERT_EQ(cfw_session_cookie_clear(&attrs, cookie,
                                               sizeof(cookie), &cwritten),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(cwritten != 0);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "__Host-session=") != NULL);
    CFW_TEST_ASSERT_TRUE(strstr(cookie, "Max-Age=0") != NULL);

    /* Undersized buffer surfaces cfw_cookie_serialize's status. */
    CFW_TEST_ASSERT_EQ(cfw_session_cookie_set(&attrs, &tv, cookie, 8, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_session_cookie_set(NULL, &tv, cookie,
                                             sizeof(cookie), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_session_cookie_read(void)
{
    static const char cookie_hdr[] =
        "other=1; session=tok-abc-123; theme=dark";
    static const char missing_hdr[] = "other=1; theme=dark";
    cfw_http_header_t headers[2];
    cfw_request_t req;
    cfw_cookie_pair_t pairs[8];
    cfw_strview_t name;
    char out[128];

    memset(&req, 0, sizeof(req));
    memset(headers, 0, sizeof(headers));
    cfw_strview_init(&headers[0].name, "Cookie", 6);
    cfw_strview_init(&headers[0].value, cookie_hdr, strlen(cookie_hdr));
    req.headers = headers;
    req.header_count = 1;
    cfw_strview_init(&name, "session", 7);

    CFW_TEST_ASSERT_EQ(cfw_session_cookie_read(&req, &name, pairs, 8, out,
                                              sizeof(out)),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(strcmp(out, "tok-abc-123") == 0);

    /* Quoted value: surrounding DQUOTEs are stripped by the parser. */
    {
        static const char quoted_hdr[] = "session=\"quoted-val\"";
        cfw_strview_init(&headers[0].value, quoted_hdr, strlen(quoted_hdr));
        CFW_TEST_ASSERT_EQ(cfw_session_cookie_read(&req, &name, pairs, 8,
                                                  out, sizeof(out)),
                           CFW_OK);
        CFW_TEST_ASSERT_TRUE(strcmp(out, "quoted-val") == 0);
    }

    /* Missing cookie name. */
    cfw_strview_init(&headers[0].value, missing_hdr, strlen(missing_hdr));
    CFW_TEST_ASSERT_EQ(cfw_session_cookie_read(&req, &name, pairs, 8, out,
                                              sizeof(out)),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* No Cookie header at all. */
    req.header_count = 0;
    CFW_TEST_ASSERT_EQ(cfw_session_cookie_read(&req, &name, pairs, 8, out,
                                              sizeof(out)),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Value too large for the output buffer. */
    {
        static const char big_hdr[] = "session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        cfw_strview_init(&headers[0].value, big_hdr, strlen(big_hdr));
        req.header_count = 1;
        CFW_TEST_ASSERT_EQ(cfw_session_cookie_read(&req, &name, pairs, 8,
                                                  out, 8),
                           CFW_ERROR_OVERFLOW);
    }
    return 0;
}

const cfw_test_case cfw_test_session_cases[] = {
    {"session_roundtrip", test_session_roundtrip},
    {"session_decode_rejections", test_session_decode_rejections},
    {"session_subject_bounds", test_session_subject_bounds},
    {"session_id_generate", test_session_id_generate},
    {"session_cookie_set_clear", test_session_cookie_set_clear},
    {"session_cookie_read", test_session_cookie_read},
    {NULL, NULL},
};
