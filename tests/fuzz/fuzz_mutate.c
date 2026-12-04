// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/*
 * Grammar-fragment mutation engine for the libFuzzer targets
 * (ADR 0104). See fuzz_mutate.h for the contract.
 *
 * The mutator is deliberately self-contained: splitmix64 PRNG,
 * fixed fragment tables, and classic havoc ops. It runs on every
 * libFuzzer mutation, so it stays allocation-light — one growable
 * scratch buffer serves all strategies. The caller reserves `cap`
 * bytes up front, so every helper below can treat
 * cfw_fuzz_scratch.buf[0..cap) as stable capacity and never needs
 * to grow mid-operation.
 */

#include "fuzz_mutate.h"

#include <stdlib.h>
#include <string.h>

/* Work-buffer ceiling: mutations beyond 1 MiB are not worth the
 * allocation; output simply stays under this cap (always <= the
 * caller's max_size). */
#define CFW_FUZZ_MUTATE_WORK_CAP ((size_t)1u << 20)

/* --- PRNG (splitmix64) --- */

static uint64_t cfw_fuzz_rng_next(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static size_t cfw_fuzz_rng_below(uint64_t *state, size_t n)
{
    return n == 0 ? 0 : (size_t)(cfw_fuzz_rng_next(state) % n);
}

static int cfw_fuzz_rng_pct(uint64_t *state, unsigned pct)
{
    return cfw_fuzz_rng_below(state, 100u) < pct;
}

/* --- Scratch work buffer --- */

static uint8_t *cfw_fuzz_scratch;
static size_t cfw_fuzz_scratch_cap;

static int cfw_fuzz_scratch_reserve(size_t need)
{
    uint8_t *nb;

    if (need <= cfw_fuzz_scratch_cap) {
        return 1;
    }
    nb = (uint8_t *)realloc(cfw_fuzz_scratch, need);
    if (nb == NULL) {
        return 0;
    }
    cfw_fuzz_scratch = nb;
    cfw_fuzz_scratch_cap = need;
    return 1;
}

/* --- Fragment tables --- */

typedef struct {
    const uint8_t *data;
    size_t len;
} cfw_fuzz_frag_t;

static cfw_fuzz_frag_t cfw_fuzz_frag_from_text(const char *s)
{
    cfw_fuzz_frag_t f;
    f.data = (const uint8_t *)s;
    f.len = strlen(s);
    return f;
}

static const char *const cfw_fuzz_http_frags[] = {
    /* request lines */
    "GET / HTTP/1.1\r\n",       "POST /submit?x=1 HTTP/1.0\r\n",
    "HEAD /a/b/c HTTP/1.1\r\n", "PUT /upload HTTP/1.1\r\n",
    "DELETE /item/42 HTTP/1.1\r\n", "OPTIONS * HTTP/1.1\r\n",
    "CONNECT example.com:443 HTTP/1.1\r\n",
    "TRACE /trace HTTP/1.1\r\n",    "PATCH /patch HTTP/1.1\r\n",
    "get /lower HTTP/1.1\r\n",      "GET / HTTP/1.1",
    "GET  HTTP/1.1\r\n",            "GET / HTTX/1.1\r\n",
    "GET / HTTP/9.9\r\n",           "GET / HTTP/1.10\r\n",
    "GET / HTTP/01.1\r\n",
    "GET http://user:pw@host:8080/p?q=1 HTTP/1.1\r\n",
    /* response status lines */
    "HTTP/1.1 200 OK\r\n",          "HTTP/1.1 404 Not Found\r\n",
    "HTTP/1.1 500 Internal Server Error\r\n",
    "HTTP/1.0 301 Moved\r\n",       "HTTP/1.1 100 Continue\r\n",
    "HTTP/1.1 101 Switching Protocols\r\n",
    "HTTP/1.1 204 No Content\r\n",  "HTTP/1.1 999 Weird\r\n",
    "HTTP/2 200 OK\r\n",            "ICY 200 OK\r\n",
    "HTTP/1.1 200\r\n",
    /* headers common to both directions */
    "Host: example.com\r\n",        "Host:\r\n",
    "host: lower\r\n",              "Content-Length: 0\r\n",
    "Content-Length: 1\r\n",        "Content-Length: 10\r\n",
    "Content-Length: 1048576\r\n",  "Content-Length: -1\r\n",
    "Content-Length: +5\r\n",       "Content-Length: 05\r\n",
    "Content-Length: 5 \r\n",
    "Content-Length: 99999999999999999999999\r\n",
    "Content-Length: 5\r\nContent-Length: 10\r\n",
    "Transfer-Encoding: chunked\r\n",
    "Transfer-Encoding: identity\r\n",
    "Transfer-Encoding: chunked, chunked\r\n",
    "Transfer-Encoding: gzip\r\n",  "Transfer-Encoding:\r\n",
    "Connection: keep-alive\r\n",   "Connection: close\r\n",
    "Connection: upgrade\r\n",      "Connection:\r\n",
    "Upgrade: websocket\r\n",       "Upgrade: h2c\r\n",
    "Expect: 100-continue\r\n",     "TE: trailers\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Type: multipart/form-data; boundary=abc\r\n",
    "Accept: */*\r\n",
    "Accept-Encoding: gzip, deflate\r\n",
    "User-Agent: cfw-fuzz\r\n",     "Cookie: a=b; c=d\r\n",
    "Range: bytes=0-99\r\n",
    "If-None-Match: \"abc\"\r\n",
    "If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
    "Location: /elsewhere\r\n",     "Server: cfw\r\n",
    "Date: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
    "X-Fuzz:\t \r\n",               " folded-header: yes\r\n",
    "Bad Header NoColon\r\n",       "Bad:Header\r\n",
    "\r\n",                         " \r\n",
    "\t\r\n",                       ": value\r\n",
    /* chunked body tokens */
    "0\r\n\r\n",                    "0\r\n\r\n\r\n",
    "1\r\nA\r\n",                   "a\r\n0123456789\r\n",
    "ff\r\n",                       "100\r\n",
    "1;ext=val\r\nA\r\n",           "0;ext\r\n\r\n",
    "0\r\nX-Trailer: v\r\n\r\n",    "g\r\n",
    " \r\n",                        "\r",
    /* misc */
    "%",                            "/%2e%2e/etc/passwd",
    "..",                           "/", "?", "&",
    "HTTP/1.1\r\n\r\n",              "\x16\x03\x01\x00\x2e\x01\x00",
};

static const char *const cfw_fuzz_http_resp_frags[] = {
    "HTTP/1.1 200 OK\r\n",          "HTTP/1.1 404 Not Found\r\n",
    "HTTP/1.1 500 X\r\n",           "HTTP/1.0 200 OK\r\n",
    "HTTP/1.1 100 Continue\r\n",    "HTTP/1.1 101 Switching Protocols\r\n",
    "HTTP/1.1 204 No Content\r\n",  "HTTP/1.1 304 Not Modified\r\n",
    "HTTP/2 200\r\n",               "HTTP/1.1 418 I'm a teapot\r\n",
    "Content-Length: 0\r\n",        "Content-Length: 5\r\n",
    "Content-Length: -1\r\n",
    "Content-Length: 99999999999999999999\r\n",
    "Content-Length: 5 \r\n",       "Content-Length: 05\r\n",
    "Transfer-Encoding: chunked\r\n",
    "Transfer-Encoding: chunked, chunked\r\n",
    "Transfer-Encoding: identity\r\n", "Connection: close\r\n",
    "Connection: keep-alive\r\n",   "Content-Type: text/html\r\n",
    "Content-Encoding: gzip\r\n",   "Set-Cookie: a=b; Path=/\r\n",
    "Date: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
    "Location: http://x/\r\n",      "Server: nginx\r\n",
    "Trailer: X-T\r\n",             "X-Fuzz: \r\n",
    "\r\n",                         " \r\n",
    "0\r\n\r\n",                    "5\r\nhello\r\n",
    "a;ext=1\r\n0123456789\r\n",    "0\r\nX-T: v\r\n\r\n",
    "strict\r\n",                   "hello world",
    "HTTP/1.1 200 OK",              "\x16\x03\x01\x00\x2e",
};

static const char *const cfw_fuzz_uri_frags[] = {
    "/",                            "/a/b/c", "/%41%42", "/%zz",
    "/%2e%2e/",                     "/..", "/.", "//a//b",
    "?q=1",                         "#frag", ":", "@",
    "user:pass@",                   "host:8080", "[::1]",
    "http://example.com/",          "https://a/b?c=d#e",
    "%",                            "%0", "%0a", "%ff",
    "%u0041",                       "..", "...", "/a b",
    "/\xc3\xa9",                    "/a;b", "/a,b", ";", ",",
    "= ",                           "%25", "%252e", "/%c0%ae",
    "?",                            "&", "=",
    "/a?b=c&d=e#f",                 "//",
};

static const char *const cfw_fuzz_query_frags[] = {
    "a=1",                          "a=1&b=2", "a", "a=", "&", "=",
    "&&",                           "a=1&&b=2", "a;b=1", "a==b",
    "a=%20",                        "a=+", "a=%", "a=%zz", "a=%ff",
    "a=%u0041",                     "a=1;b=2;c=3", "key", ";",
    "%26",                          "a=%26b", "flag", "a=1&a=2",
    "a=123456789012345678901234567890",
    ";jsessionid=abc",              "?a=1", "a b=1", "a\tb=1",
    "a=%E2%82%AC",                  "a=%ed%a0%80", "a=\r\n",
    "a=\x00" "b=1",
};

static const char *const cfw_fuzz_cookie_frags[] = {
    "a=1",                          "session=abc123", "id=42",
    "a=1; b=2",                     "; ", ";", "=", "&",
    "a",                            "a=", "a==b", "a=b=c",
    "\"quoted\"",                   "a=\"v\"", "\"a\"=\"b\"",
    "a=%20",                        "a=%zz", "a=%ff",
    "a b=1",                        "a\tb=1", "a\x01" "b=1",
    "a=\r\n",                       "a=\x7f",
    "name",                         "=value", ";name=value",
    ";;a=1;;",                      "a=1;b=2;c=3;d=4",
    "a=1 ; b=2",                    " a=1", "a=1 ",
    "a-b_c.d=1",                    "a=b;c=d;e=f",
    "%3D",                          "a=%3B", "=;",
};

static const char *const cfw_fuzz_multipart_frags[] = {
    "--boundary\r\n",               "--boundary--\r\n",
    "--\r\n",                       "\r\n--boundary\r\n",
    "Content-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n",
    "Content-Disposition: form-data; name=\"field\"\r\n",
    "Content-Type: text/plain\r\n",
    "Content-Type: application/octet-stream\r\n",
    "Content-Transfer-Encoding: base64\r\n",
    "\r\n",                         "hello",
    "Content-Disposition:",         "name=\"", "filename=\"",
    "boundary=",                    "------boundary",
    "--boundary\r\nContent-",       "\r\n\r\n",
    "GIF89a",                       "\x89PNG\r\n\x1a\n",
    "%PDF-1.4",                     "\x00\x01\x02\x03",
};

static const char *const cfw_fuzz_path_frags[] = {
    "/",                            "/index.html", "/a/b/c.txt",
    "../",                          "../../etc/passwd",
    "..%2f",                        "%2e%2e/", "%2e%2e%2f",
    "..;/",                         "/./", "//", "/././",
    "....//",                       "..%252f", "%c0%ae%c0%ae/",
    "/%2e%2e%2fetc/passwd",         "file:///etc/passwd",
    "C:\\windows\\",                "\\", "a b",
    "/a/../b",                      "/..//", "a/../../b",
    "/static/../secret",            "/%2e%2e%5c",
    "....//....//",                 "/./.././",
    "/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "..\\",                         "/..\\",
    /* fuzz_static request-line + header grammar: first line is
     * "[METHOD ]path", later lines are "Name: value" headers. */
    "GET /index.html\nRange: bytes=0-10",
    "HEAD /\nIf-None-Match: *",
    "GET /\nAccept-Encoding: gzip, br",
    "POST /x\nIf-Match: \"abc\"",
    "GET /a%2e%2e/b\nIf-Range: \"v1\"\nRange: bytes=-5",
};

/* Binary WS fragments — frame headers, length forms, mask keys,
 * and UTF-8 payloads including deliberately invalid sequences. */
static const cfw_fuzz_frag_t cfw_fuzz_ws_frags[] = {
    { (const uint8_t *)"\x81", 1 },          /* FIN text */
    { (const uint8_t *)"\x82", 1 },          /* FIN binary */
    { (const uint8_t *)"\x88", 1 },          /* close */
    { (const uint8_t *)"\x89", 1 },          /* ping */
    { (const uint8_t *)"\x8a", 1 },          /* pong */
    { (const uint8_t *)"\x80", 1 },          /* continuation */
    { (const uint8_t *)"\x00", 1 },
    { (const uint8_t *)"\x0b", 1 },
    { (const uint8_t *)"\x83", 1 },
    { (const uint8_t *)"\x87", 1 },
    { (const uint8_t *)"\xc1", 1 },
    { (const uint8_t *)"\xf1", 1 },
    { (const uint8_t *)"\x81\x85", 2 },      /* masked short frame */
    { (const uint8_t *)"\x81\x80", 2 },      /* empty payload */
    { (const uint8_t *)"\x82\xfe", 2 },      /* 16-bit length */
    { (const uint8_t *)"\x82\xff", 2 },      /* 64-bit length */
    { (const uint8_t *)"\x82\x7e\x00\x10", 4 },
    { (const uint8_t *)"\x81\x7e\xff\xff", 4 },
    { (const uint8_t *)"\x89\x80\x12\x34\x56\x78", 6 },
    { (const uint8_t *)"\x12\x34\x56\x78", 4 }, /* mask key */
    { (const uint8_t *)"hello", 5 },
    { (const uint8_t *)"\xc3\xa9", 2 },      /* é */
    { (const uint8_t *)"\xe2\x82\xac", 3 },  /* € */
    { (const uint8_t *)"\xed\xa0\x80", 3 },  /* surrogate — invalid */
    { (const uint8_t *)"\xc0\xaf", 2 },      /* overlong — invalid */
    { (const uint8_t *)"\xc3", 1 },          /* truncated sequence */
    { (const uint8_t *)"\xf0\x9f\x98\x80", 4 },
    { (const uint8_t *)"\x81\x05hello", 7 },
    { (const uint8_t *)"\x88\x02\x03\xe8", 4 },
};

/* Binary HTTP/2 fragments: the client connection preface, complete
 * frames (SETTINGS/HEADERS/DATA/RST_STREAM/WINDOW_UPDATE/PING/
 * GOAWAY/PRIORITY/CONTINUATION), bare HPACK block pieces, and
 * deliberately malformed headers. Fragments are spliced into the
 * seq-script payload stream, so a fragment lands wherever the cut
 * point falls — inside a frame, between frames, or inside the 3-byte
 * action header (which havoc then repairs or discards). */
static const cfw_fuzz_frag_t cfw_fuzz_h2_frags[] = {
    /* client connection preface (24 octets) */
    { (const uint8_t *)"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24 },
    /* SETTINGS: empty, ACK, and a few payload shapes */
    { (const uint8_t *)"\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9 },
    { (const uint8_t *)"\x00\x00\x00\x04\x01\x00\x00\x00\x00", 9 },
    { (const uint8_t *)"\x00\x00\x06\x04\x00\x00\x00\x00\x00"
                       "\x00\x04\x00\x10\x00\x00", 15 },
    { (const uint8_t *)"\x00\x00\x06\x04\x00\x00\x00\x00\x00"
                       "\x00\x01\x00\x00\x10\x00\x00", 15 },
    /* HEADERS carrying a minimal GET / request (HPACK: indexed
     * :method GET, :scheme http, :path /, literal :authority "h") */
    { (const uint8_t *)"\x00\x00\x06\x01\x05\x00\x00\x00\x01"
                       "\x82\x86\x84\x41\x01\x68", 15 },
    /* same block without END_STREAM, streams 3 and 5 */
    { (const uint8_t *)"\x00\x00\x06\x01\x04\x00\x00\x00\x03"
                       "\x82\x86\x84\x41\x01\x68", 15 },
    { (const uint8_t *)"\x00\x00\x06\x01\x04\x00\x00\x00\x05"
                       "\x82\x86\x84\x41\x01\x68", 15 },
    /* HEADERS with END_STREAM but no END_HEADERS, split across a
     * CONTINUATION carrying the rest of the HPACK block */
    { (const uint8_t *)"\x00\x00\x03\x01\x01\x00\x00\x00\x07"
                       "\x82\x86\x84", 12 },
    { (const uint8_t *)"\x00\x00\x03\x09\x04\x00\x00\x00\x07"
                       "\x41\x01\x68", 12 },
    /* HEADERS with PADDED and PRIORITY flags set: pad length 2,
     * dependency stream 1 weight 255, 6-byte HPACK block, 2 pad */
    { (const uint8_t *)"\x00\x00\x0e\x01\x2c\x00\x00\x00\x09"
                       "\x02\x00\x00\x00\x01\xff\x82\x86\x84"
                       "\x41\x01\x68\x00\x00", 23 },
    /* POST variant: :method POST, literal :path /submit value */
    { (const uint8_t *)"\x00\x00\x0e\x01\x05\x00\x00\x00\x0b"
                       "\x83\x86\x44\x07/submit\x41\x01\x68", 23 },
    /* DATA frames */
    { (const uint8_t *)"\x00\x00\x04\x00\x01\x00\x00\x00\x03"
                       "ping", 13 },
    { (const uint8_t *)"\x00\x00\x00\x00\x00\x00\x00\x00\x01", 9 },
    /* RST_STREAM: CANCEL and PROTOCOL_ERROR on stream 1 */
    { (const uint8_t *)"\x00\x00\x04\x03\x00\x00\x00\x00\x01"
                       "\x00\x00\x00\x08", 13 },
    { (const uint8_t *)"\x00\x00\x04\x03\x00\x00\x00\x00\x01"
                       "\x00\x00\x00\x01", 13 },
    /* WINDOW_UPDATE: connection-level and stream-level */
    { (const uint8_t *)"\x00\x00\x04\x08\x00\x00\x00\x00\x00"
                       "\x7f\xff\xff\xff", 13 },
    { (const uint8_t *)"\x00\x00\x04\x08\x00\x00\x00\x00\x01"
                       "\x00\x10\x00\x00", 13 },
    /* PING with and without ACK */
    { (const uint8_t *)"\x00\x00\x08\x06\x00\x00\x00\x00\x00"
                       "\x01\x02\x03\x04\x05\x06\x07\x08", 17 },
    { (const uint8_t *)"\x00\x00\x08\x06\x01\x00\x00\x00\x00"
                       "\x01\x02\x03\x04\x05\x06\x07\x08", 17 },
    /* GOAWAY: clean and with a last-stream/error payload */
    { (const uint8_t *)"\x00\x00\x08\x07\x00\x00\x00\x00\x00"
                       "\x00\x00\x00\x01\x00\x00\x00\x00", 17 },
    { (const uint8_t *)"\x00\x00\x0d\x07\x00\x00\x00\x00\x00"
                       "\x00\x00\x00\x03\x00\x00\x00\x02"
                       "debug", 22 },
    /* PRIORITY (len 5, exclusive+dep+weight) on stream 1 */
    { (const uint8_t *)"\x00\x00\x05\x02\x00\x00\x00\x00\x01"
                       "\x00\x00\x00\x00\x10", 14 },
    /* Malformed: unknown frame type, oversized length, bad flags */
    { (const uint8_t *)"\xff\xff\xff\xff\x00\x00\x00\x00\x00", 9 },
    { (const uint8_t *)"\x00\x00\x00\x63\x05\x00\x00\x00\x00\x01", 9 },
    /* Bare HPACK pieces (land inside HEADERS payloads when spliced
     * after a frame header) */
    { (const uint8_t *)"\x82", 1 },
    { (const uint8_t *)"\x86", 1 },
    { (const uint8_t *)"\x84", 1 },
    { (const uint8_t *)"\x41\x01\x68", 3 },
    { (const uint8_t *)"\x01\x01\x68", 3 },   /* lit-wo-idx name 1 */
    { (const uint8_t *)"\x11\x01\x68", 3 },   /* never-indexed name 1 */
    { (const uint8_t *)"\x00\x05:path"
                       "\x01/", 9 },          /* lit-wo-idx new name */
    { (const uint8_t *)"\x3f\xe1\x1f", 3 },   /* dyn table size 4096 */
    { (const uint8_t *)"\xbe", 1 },           /* indexed dynamic 62 */
    { (const uint8_t *)"\x8a\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab"
                       "\x90\xf4\xff", 11 }, /* huffman "www.example.com" */
};

static size_t cfw_fuzz_frag_count(cfw_fuzz_family_t family)
{
    switch (family) {
    case CFW_FUZZ_FAMILY_HTTP:
        return sizeof(cfw_fuzz_http_frags) / sizeof(cfw_fuzz_http_frags[0]);
    case CFW_FUZZ_FAMILY_HTTP_RESP:
        return sizeof(cfw_fuzz_http_resp_frags) /
               sizeof(cfw_fuzz_http_resp_frags[0]);
    case CFW_FUZZ_FAMILY_URI:
        return sizeof(cfw_fuzz_uri_frags) / sizeof(cfw_fuzz_uri_frags[0]);
    case CFW_FUZZ_FAMILY_QUERY:
        return sizeof(cfw_fuzz_query_frags) /
               sizeof(cfw_fuzz_query_frags[0]);
    case CFW_FUZZ_FAMILY_MULTIPART:
        return sizeof(cfw_fuzz_multipart_frags) /
               sizeof(cfw_fuzz_multipart_frags[0]);
    case CFW_FUZZ_FAMILY_WS:
        return sizeof(cfw_fuzz_ws_frags) / sizeof(cfw_fuzz_ws_frags[0]);
    case CFW_FUZZ_FAMILY_PATH:
        return sizeof(cfw_fuzz_path_frags) /
               sizeof(cfw_fuzz_path_frags[0]);
    case CFW_FUZZ_FAMILY_H2:
        return sizeof(cfw_fuzz_h2_frags) / sizeof(cfw_fuzz_h2_frags[0]);
    case CFW_FUZZ_FAMILY_COOKIE:
        return sizeof(cfw_fuzz_cookie_frags) /
               sizeof(cfw_fuzz_cookie_frags[0]);
    }
    return 0;
}

static cfw_fuzz_frag_t cfw_fuzz_frag_at(cfw_fuzz_family_t family,
                                        size_t index)
{
    switch (family) {
    case CFW_FUZZ_FAMILY_HTTP:
        return cfw_fuzz_frag_from_text(cfw_fuzz_http_frags[index]);
    case CFW_FUZZ_FAMILY_HTTP_RESP:
        return cfw_fuzz_frag_from_text(
            cfw_fuzz_http_resp_frags[index]);
    case CFW_FUZZ_FAMILY_URI:
        return cfw_fuzz_frag_from_text(cfw_fuzz_uri_frags[index]);
    case CFW_FUZZ_FAMILY_QUERY:
        return cfw_fuzz_frag_from_text(cfw_fuzz_query_frags[index]);
    case CFW_FUZZ_FAMILY_MULTIPART:
        return cfw_fuzz_frag_from_text(cfw_fuzz_multipart_frags[index]);
    case CFW_FUZZ_FAMILY_WS:
        return cfw_fuzz_ws_frags[index];
    case CFW_FUZZ_FAMILY_PATH:
        return cfw_fuzz_frag_from_text(cfw_fuzz_path_frags[index]);
    case CFW_FUZZ_FAMILY_H2:
        return cfw_fuzz_h2_frags[index];
    case CFW_FUZZ_FAMILY_COOKIE:
        return cfw_fuzz_frag_from_text(cfw_fuzz_cookie_frags[index]);
    }
    {
        cfw_fuzz_frag_t empty = { NULL, 0 };
        return empty;
    }
}

/* All helpers write into cfw_fuzz_scratch.buf[0..cap); the caller has
 * already reserved `cap` bytes, so no helper ever reallocs. */

/* Splice: compose output from fragments plus occasional parent
 * slices and random byte runs. */
static size_t cfw_fuzz_construct_splice(size_t cap, const uint8_t *parent,
                                        size_t psize, uint64_t *rng,
                                        cfw_fuzz_family_t family)
{
    size_t nfrag = cfw_fuzz_frag_count(family);
    size_t parts = 1 + cfw_fuzz_rng_below(rng, 8);
    size_t wlen = 0;
    size_t i;

    for (i = 0; i < parts; ++i) {
        if (nfrag > 0 &&
            (psize == 0 || !cfw_fuzz_rng_pct(rng, 20))) {
            cfw_fuzz_frag_t f = cfw_fuzz_frag_at(
                family, cfw_fuzz_rng_below(rng, nfrag));
            if (f.len > cap - wlen) {
                break;
            }
            memcpy(cfw_fuzz_scratch + wlen, f.data, f.len);
            wlen += f.len;
        } else if (psize > 0 && wlen < cap) {
            /* Slice of the parent input. */
            size_t off = cfw_fuzz_rng_below(rng, psize);
            size_t len = 1 + cfw_fuzz_rng_below(rng, 64);
            if (off + len > psize) {
                len = psize - off;
            }
            if (len > cap - wlen) {
                len = cap - wlen;
            }
            memcpy(cfw_fuzz_scratch + wlen, parent + off, len);
            wlen += len;
        } else {
            break;
        }
        /* Occasional raw random byte run between parts. */
        if (cfw_fuzz_rng_pct(rng, 15) && wlen < cap) {
            uint8_t junk[8];
            size_t jn = 1 + cfw_fuzz_rng_below(rng, sizeof(junk));
            size_t j;
            for (j = 0; j < jn; ++j) {
                junk[j] = (uint8_t)cfw_fuzz_rng_next(rng);
            }
            if (jn > cap - wlen) {
                jn = cap - wlen;
            }
            memcpy(cfw_fuzz_scratch + wlen, junk, jn);
            wlen += jn;
        }
    }
    return wlen;
}

/* Insert: keep the parent, splice fragments in at random offsets. */
static size_t cfw_fuzz_construct_insert(size_t cap, const uint8_t *parent,
                                        size_t psize, uint64_t *rng,
                                        cfw_fuzz_family_t family)
{
    size_t nfrag = cfw_fuzz_frag_count(family);
    size_t inserts;
    size_t i;
    size_t wlen;

    if (psize > cap) {
        psize = cap;
    }
    memcpy(cfw_fuzz_scratch, parent, psize);
    wlen = psize;

    inserts = 1 + cfw_fuzz_rng_below(rng, 3);
    for (i = 0; i < inserts && nfrag > 0 && wlen < cap; ++i) {
        cfw_fuzz_frag_t f =
            cfw_fuzz_frag_at(family,
                             cfw_fuzz_rng_below(rng, nfrag));
        size_t pos = cfw_fuzz_rng_below(rng, wlen + 1);
        size_t tail = wlen - pos;

        if (f.len > cap - wlen) {
            continue;
        }
        memmove(cfw_fuzz_scratch + pos + f.len, cfw_fuzz_scratch + pos,
                tail);
        memcpy(cfw_fuzz_scratch + pos, f.data, f.len);
        wlen += f.len;
    }
    return wlen;
}

/* --- Havoc operations on the work buffer --- */

static const uint8_t cfw_fuzz_interesting8[] = {
    0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, '0', '9', '\r', '\n', ' ',
};

/* `w` is cfw_fuzz_scratch with guaranteed capacity `cap`; every op
 * bounds-checks against cap so the pointer never needs revalidation. */
static void cfw_fuzz_havoc(uint8_t *w, size_t *wlen, size_t cap,
                           uint64_t *rng, cfw_fuzz_family_t family)
{
    size_t ops = 1 + cfw_fuzz_rng_below(rng, 6);
    size_t i;

    for (i = 0; i < ops && *wlen > 0; ++i) {
        size_t pos = cfw_fuzz_rng_below(rng, *wlen);
        unsigned op = (unsigned)cfw_fuzz_rng_below(rng, 9);

        switch (op) {
        case 0: /* bit flip */
            w[pos] ^= (uint8_t)(1u << cfw_fuzz_rng_below(rng, 8));
            break;
        case 1: /* interesting byte */
            w[pos] = cfw_fuzz_interesting8[
                cfw_fuzz_rng_below(rng,
                                   sizeof(cfw_fuzz_interesting8))];
            break;
        case 2: /* arithmetic nudge */
            w[pos] = (uint8_t)(w[pos] +
                               (cfw_fuzz_rng_pct(rng, 50) ? 1 : -1));
            break;
        case 3: /* overwrite with interesting u16 */
            if (pos + 2 <= *wlen) {
                uint16_t v = (uint16_t)(1u << cfw_fuzz_rng_below(rng, 16));
                memcpy(w + pos, &v, sizeof(v));
            }
            break;
        case 4: /* overwrite with interesting u32 */
            if (pos + 4 <= *wlen) {
                uint32_t v =
                    (uint32_t)cfw_fuzz_rng_next(rng) | UINT32_C(0x80000000);
                memcpy(w + pos, &v, sizeof(v));
            }
            break;
        case 5: { /* delete a span */
            size_t len = 1 + cfw_fuzz_rng_below(rng, 33);
            if (len > *wlen - pos) {
                len = *wlen - pos;
            }
            memmove(w + pos, w + pos + len, *wlen - pos - len);
            *wlen -= len;
            break;
        }
        case 6: { /* clone a span elsewhere */
            size_t len = 1 + cfw_fuzz_rng_below(rng, 33);
            size_t dst;
            if (len > *wlen - pos || *wlen + len > cap) {
                break;
            }
            dst = cfw_fuzz_rng_below(rng, *wlen + 1);
            memmove(w + dst + len, w + dst, *wlen - dst);
            memmove(w + dst, w + pos, len);
            *wlen += len;
            break;
        }
        case 7: { /* overwrite span with a family fragment */
            size_t nfrag = cfw_fuzz_frag_count(family);
            cfw_fuzz_frag_t f;
            if (nfrag == 0) {
                break;
            }
            f = cfw_fuzz_frag_at(family,
                                 cfw_fuzz_rng_below(rng, nfrag));
            if (f.len <= *wlen - pos) {
                memcpy(w + pos, f.data, f.len);
            }
            break;
        }
        default: /* truncate */
            *wlen = pos;
            break;
        }
    }
}

/* --- Public entry points --- */

size_t cfw_fuzz_mutate(uint8_t *data, size_t size, size_t max_size,
                       uint64_t seed, cfw_fuzz_family_t family)
{
    uint64_t rng;
    size_t cap;
    size_t wlen = 0;
    unsigned op;

    if (max_size == 0) {
        return 0;
    }
    cap = max_size < CFW_FUZZ_MUTATE_WORK_CAP ? max_size
                                              : CFW_FUZZ_MUTATE_WORK_CAP;
    if (size > cap) {
        size = cap;
    }
    rng = seed == 0 ? UINT64_C(0x243f6a8885a308d3) : seed;

    /* Reserve once up front so the scratch pointer stays valid for
     * the whole mutation — no helper can trigger a realloc. */
    if (!cfw_fuzz_scratch_reserve(cap)) {
        return size;
    }

    /* Phase 1: construct. */
    op = (unsigned)cfw_fuzz_rng_below(&rng, 100);
    if (op < 35 && cfw_fuzz_frag_count(family) > 0) {
        wlen = cfw_fuzz_construct_splice(cap, data, size, &rng, family);
    } else if (op < 65 && cfw_fuzz_frag_count(family) > 0 && size > 0) {
        wlen = cfw_fuzz_construct_insert(cap, data, size, &rng, family);
    } else {
        memcpy(cfw_fuzz_scratch, data, size);
        wlen = size;
    }

    /* Phase 2: havoc. */
    cfw_fuzz_havoc(cfw_fuzz_scratch, &wlen, cap, &rng, family);

    memcpy(data, cfw_fuzz_scratch, wlen);
    return wlen;
}

size_t cfw_fuzz_crossover(const uint8_t *d1, size_t s1,
                          const uint8_t *d2, size_t s2,
                          uint8_t *out, size_t max_out, uint64_t seed,
                          cfw_fuzz_family_t family)
{
    uint64_t rng;
    size_t cap;
    size_t c1;
    size_t c2;
    size_t nfrag;
    size_t len = 0;

    if (max_out == 0 || out == NULL) {
        return 0;
    }
    if (s1 == 0 && s2 == 0) {
        return 0;
    }
    cap = s1 > s2 ? s1 : s2;
    if (cap > max_out) {
        cap = max_out;
    }
    if (cap > CFW_FUZZ_MUTATE_WORK_CAP) {
        cap = CFW_FUZZ_MUTATE_WORK_CAP;
    }
    rng = seed == 0 ? UINT64_C(0x452821e638d01377) : seed;
    nfrag = cfw_fuzz_frag_count(family);

    c1 = s1 > 0 ? cfw_fuzz_rng_below(&rng, s1 + 1) : 0;
    c2 = s2 > 0 ? cfw_fuzz_rng_below(&rng, s2 + 1) : 0;
    if (c1 > cap) {
        c1 = cap;
    }

    /* Classic splice: prefix of d1 + suffix of d2, written directly
     * into `out` (capacity max_out >= cap). */
    if (c1 > 0) {
        memcpy(out, d1, c1);
    }
    len = c1;
    {
        size_t tail = s2 - c2;
        if (tail > cap - len) {
            tail = cap - len;
        }
        if (tail > 0) {
            memcpy(out + len, d2 + c2, tail);
            len += tail;
        }
    }

    /* Sometimes bridge the junction with a family fragment. */
    if (nfrag > 0 && cfw_fuzz_rng_pct(&rng, 40)) {
        cfw_fuzz_frag_t f = cfw_fuzz_frag_at(
            family, cfw_fuzz_rng_below(&rng, nfrag));
        size_t room = cap - len;
        if (f.len > room) {
            f.len = room;
        }
        if (f.len > 0) {
            memcpy(out + len, f.data, f.len);
            len += f.len;
        }
    }

    return len;
}
