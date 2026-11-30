/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/http2_frame.h>

cfw_status_t cfw_h2_frame_parse_header(const unsigned char *buf,
                                       size_t size, cfw_h2_frame_t *out)
{
    uint32_t length;
    uint32_t stream_id;

    if (buf == NULL || out == NULL || size < CFW_H2_FRAME_HEADER_SIZE) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    length = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) |
             (uint32_t)buf[2];
    stream_id = ((uint32_t)buf[5] << 24) | ((uint32_t)buf[6] << 16) |
                ((uint32_t)buf[7] << 8) | (uint32_t)buf[8];
    /* The high bit of the stream identifier is reserved and must be
     * ignored on receipt (RFC 9113 4.1). */
    stream_id &= 0x7FFFFFFFu;

    out->length = length;
    out->type = buf[3];
    out->flags = buf[4];
    out->stream_id = stream_id;
    out->payload = NULL;
    return CFW_OK;
}

cfw_status_t cfw_h2_frame_encode_header(unsigned char *out,
                                        const cfw_h2_frame_t *frame)
{
    uint32_t length;
    uint32_t stream_id;

    if (out == NULL || frame == NULL ||
        frame->length > CFW_H2_FRAME_MAX_PAYLOAD ||
        frame->stream_id > 0x7FFFFFFFu) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    length = frame->length;
    stream_id = frame->stream_id;
    out[0] = (unsigned char)(length >> 16);
    out[1] = (unsigned char)(length >> 8);
    out[2] = (unsigned char)length;
    out[3] = frame->type;
    out[4] = frame->flags;
    out[5] = (unsigned char)(stream_id >> 24);
    out[6] = (unsigned char)(stream_id >> 16);
    out[7] = (unsigned char)(stream_id >> 8);
    out[8] = (unsigned char)stream_id;
    return CFW_OK;
}

int cfw_h2_frame_settings_payload_valid(const cfw_h2_frame_t *frame)
{
    if (frame == NULL || frame->type != CFW_H2_FRAME_SETTINGS ||
        frame->stream_id != 0) {
        return 0;
    }
    if ((frame->flags & CFW_H2_FLAG_ACK) != 0) {
        /* ACK SETTINGS carries no payload and ignores other flags
         * per RFC 9113 6.5 (receipt is a connection error). */
        return frame->length == 0;
    }
    return frame->length % 6u == 0;
}
