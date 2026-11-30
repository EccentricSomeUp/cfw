/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static int test_h2_frame_header_roundtrip(void)
{
    /* RFC 7540-style example: HEADERS frame, stream 1. */
    static const unsigned char wire[9] = {
        0x00, 0x00, 0x0D, /* length 13 */
        0x01,             /* HEADERS */
        0x04,             /* END_HEADERS */
        0x00, 0x00, 0x00, 0x01 /* stream 1 */
    };
    static const unsigned char payload[13] = {
        0x88, 0x86, 0x44, 0x0f, 0x77, 0x09, 0x29, 0x92,
        0x4d, 0x5f, 0x81, 0x37, 0x5f
    };
    cfw_h2_frame_t frame;
    unsigned char encoded[9];
    unsigned char buf[64];
    size_t i;

    memset(&frame, 0, sizeof(frame));
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(NULL, 9, &frame),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(wire, 8, &frame),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(wire, 9, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(wire, 9, &frame),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(frame.length, 13u);
    CFW_TEST_ASSERT_EQ(frame.type, CFW_H2_FRAME_HEADERS);
    CFW_TEST_ASSERT_EQ(frame.flags, CFW_H2_FLAG_END_HEADERS);
    CFW_TEST_ASSERT_EQ(frame.stream_id, 1u);
    CFW_TEST_ASSERT_TRUE(frame.payload == NULL);

    /* Re-encode must reproduce the header octets. */
    frame.payload = payload;
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_encode_header(encoded, &frame),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(memcmp(encoded, wire, 9), 0);

    /* Full frame: header + payload parses identically. */
    memcpy(buf, wire, 9);
    memcpy(buf + 9, payload, sizeof(payload));
    memset(&frame, 0, sizeof(frame));
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(buf, sizeof(buf),
                                               &frame),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(frame.length, 13u);
    (void)i;
    return 0;
}

static int test_h2_frame_stream_id_reserved_bit(void)
{
    /* Reserved high bit set on the wire must be masked off. */
    unsigned char wire[9] = {
        0x00, 0x00, 0x00, 0x04, 0x00,
        0x80, 0x00, 0x00, 0x2A /* R=1, stream 42 */
    };
    cfw_h2_frame_t frame;

    CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(wire, 9, &frame),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(frame.stream_id, 42u);

    /* Encoding a stream_id with bit 31 set is rejected. */
    frame.stream_id = 0x80000000u;
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_encode_header(wire, &frame),
                       CFW_ERROR_INVALID_ARGUMENT);
    frame.stream_id = 0x7FFFFFFFu;
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_encode_header(wire, &frame),
                       CFW_OK);
    /* Top payload-length bit pattern still encodes (24-bit field). */
    frame.length = CFW_H2_FRAME_MAX_PAYLOAD;
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_encode_header(wire, &frame),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(wire[0], 0xFF);
    CFW_TEST_ASSERT_EQ(wire[1], 0xFF);
    CFW_TEST_ASSERT_EQ(wire[2], 0xFF);
    frame.length = CFW_H2_FRAME_MAX_PAYLOAD + 1u;
    CFW_TEST_ASSERT_EQ(cfw_h2_frame_encode_header(wire, &frame),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_h2_frame_settings_valid(void)
{
    cfw_h2_frame_t frame;

    memset(&frame, 0, sizeof(frame));
    frame.type = CFW_H2_FRAME_SETTINGS;
    frame.stream_id = 0;
    frame.length = 0;
    frame.flags = 0;
    CFW_TEST_ASSERT_TRUE(cfw_h2_frame_settings_payload_valid(&frame));
    frame.length = 6;
    CFW_TEST_ASSERT_TRUE(cfw_h2_frame_settings_payload_valid(&frame));
    frame.length = 12;
    CFW_TEST_ASSERT_TRUE(cfw_h2_frame_settings_payload_valid(&frame));
    frame.length = 5;
    CFW_TEST_ASSERT_TRUE(!cfw_h2_frame_settings_payload_valid(&frame));
    frame.length = 7;
    CFW_TEST_ASSERT_TRUE(!cfw_h2_frame_settings_payload_valid(&frame));

    /* ACK must be empty. */
    frame.length = 0;
    frame.flags = CFW_H2_FLAG_ACK;
    CFW_TEST_ASSERT_TRUE(cfw_h2_frame_settings_payload_valid(&frame));
    frame.length = 6;
    CFW_TEST_ASSERT_TRUE(!cfw_h2_frame_settings_payload_valid(&frame));

    /* SETTINGS on a stream, or a non-SETTINGS type, is invalid. */
    frame.flags = 0;
    frame.length = 6;
    frame.stream_id = 1;
    CFW_TEST_ASSERT_TRUE(!cfw_h2_frame_settings_payload_valid(&frame));
    frame.stream_id = 0;
    frame.type = CFW_H2_FRAME_HEADERS;
    frame.length = 0;
    CFW_TEST_ASSERT_TRUE(!cfw_h2_frame_settings_payload_valid(&frame));
    CFW_TEST_ASSERT_TRUE(!cfw_h2_frame_settings_payload_valid(NULL));
    return 0;
}

static int test_h2_frame_type_flag_constants(void)
{
    /* Sanity: wire values match RFC 9113 assignments. */
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_DATA, 0x0);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_HEADERS, 0x1);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_PRIORITY, 0x2);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_RST_STREAM, 0x3);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_SETTINGS, 0x4);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_PUSH_PROMISE, 0x5);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_PING, 0x6);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_GOAWAY, 0x7);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_WINDOW_UPDATE, 0x8);
    CFW_TEST_ASSERT_EQ(CFW_H2_FRAME_CONTINUATION, 0x9);
    CFW_TEST_ASSERT_EQ(CFW_H2_SETTINGS_MAX_FRAME_SIZE, 0x5);
    CFW_TEST_ASSERT_EQ(CFW_H2_DEFAULT_MAX_FRAME_SIZE, 16384u);
    return 0;
}

const cfw_test_case cfw_test_http2_frame_cases[] = {
    {"http2_frame_header_roundtrip", test_h2_frame_header_roundtrip},
    {"http2_frame_stream_id_reserved_bit",
     test_h2_frame_stream_id_reserved_bit},
    {"http2_frame_settings_valid", test_h2_frame_settings_valid},
    {"http2_frame_type_flag_constants", test_h2_frame_type_flag_constants},
    {NULL, NULL},
};
