/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/status.h>

const char *cfw_status_string(cfw_status_t status)
{
    switch (status) {
    case CFW_OK:
        return "ok";
    case CFW_ERROR_INVALID_ARGUMENT:
        return "invalid_argument";
    case CFW_ERROR_NOMEM:
        return "nomem";
    case CFW_ERROR_IO:
        return "io";
    case CFW_ERROR_TIMEOUT:
        return "timeout";
    case CFW_ERROR_UNAVAILABLE:
        return "unavailable";
    case CFW_ERROR_INTERNAL:
        return "internal";
    case CFW_ERROR_OVERFLOW:
        return "overflow";
    case CFW_ERROR_WOULDBLOCK:
        return "wouldblock";
    case CFW_ERROR_NOT_FOUND:
        return "not_found";
    case CFW_ERROR_PROTOCOL:
        return "protocol";
    default:
        return "unknown";
    }
}
