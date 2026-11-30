/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/tracer.h>

#include <cfw/random.h>

#include <stdlib.h>
#include <string.h>

enum cfw_span_state {
    CFW_SPAN_FREE = 0,
    CFW_SPAN_OPEN,
    CFW_SPAN_READY
};

typedef struct cfw_span_attr_slot {
    char key[CFW_SPAN_ATTR_KEY_MAX + 1u];
    cfw_span_attr_type_t type;
    /* Byte length of `as.string`; only meaningful for STRING attrs.
     * Stored separately so interior NUL bytes survive the copy. */
    size_t string_len;
    union {
        char string[CFW_SPAN_ATTR_STRING_MAX + 1u];
        int boolean;
        int64_t integer;
        double real;
    } as;
} cfw_span_attr_slot_t;

struct cfw_trace_span {
    cfw_tracer_t *tracer;
    int state;
    int64_t start_unix_nano;
    int64_t end_unix_nano;
    cfw_span_kind_t kind;
    cfw_span_status_code_t status;
    uint8_t flags;
    size_t attr_count;
    size_t status_message_len;
    unsigned char trace_id[16];
    unsigned char span_id[8];
    char name[CFW_SPAN_NAME_MAX + 1u];
    char status_message[CFW_SPAN_STATUS_MESSAGE_MAX + 1u];
    cfw_span_attr_slot_t attrs[CFW_SPAN_MAX_ATTRIBUTES];
};

struct cfw_tracer {
    cfw_trace_span_t *slots;
    size_t *free_stack;
    size_t free_count;
    size_t *ready;
    size_t ready_head;
    size_t ready_count;
    size_t max_spans;
};

static int cfw_span_id_nonzero(const unsigned char *id, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (id[i] != 0) {
            return 1;
        }
    }
    return 0;
}

static cfw_status_t cfw_tracer_push_ready(cfw_tracer_t *tracer,
                                        size_t index)
{
    size_t tail;

    tail = (tracer->ready_head + tracer->ready_count) % tracer->max_spans;
    tracer->ready[tail] = index;
    tracer->ready_count++;
    return CFW_OK;
}

cfw_status_t cfw_tracer_create(const cfw_tracer_options_t *options,
                               cfw_tracer_t **out)
{
    cfw_tracer_t *tracer;
    size_t max_spans;
    size_t i;

    if (out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *out = NULL;
    max_spans = options != NULL && options->max_spans != 0
                    ? options->max_spans
                    : CFW_TRACER_MAX_SPANS_DEFAULT;
    if (max_spans == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    tracer = calloc(1, sizeof(*tracer));
    if (tracer == NULL) {
        return CFW_ERROR_NOMEM;
    }
    tracer->max_spans = max_spans;
    tracer->slots = calloc(max_spans, sizeof(cfw_trace_span_t));
    tracer->free_stack = malloc(max_spans * sizeof(size_t));
    tracer->ready = malloc(max_spans * sizeof(size_t));
    if (tracer->slots == NULL || tracer->free_stack == NULL ||
        tracer->ready == NULL) {
        free(tracer->slots);
        free(tracer->free_stack);
        free(tracer->ready);
        free(tracer);
        return CFW_ERROR_NOMEM;
    }
    for (i = 0; i < max_spans; i++) {
        tracer->slots[i].state = CFW_SPAN_FREE;
        tracer->slots[i].tracer = tracer;
        tracer->free_stack[i] = max_spans - 1u - i;
    }
    tracer->free_count = max_spans;
    *out = tracer;
    return CFW_OK;
}

void cfw_tracer_destroy(cfw_tracer_t *tracer)
{
    if (tracer == NULL) {
        return;
    }
    free(tracer->slots);
    free(tracer->free_stack);
    free(tracer->ready);
    free(tracer);
}

cfw_status_t cfw_span_start(cfw_tracer_t *tracer,
                            const cfw_span_start_options_t *options,
                            cfw_trace_span_t **out)
{
    cfw_trace_span_t *span;
    size_t index;
    size_t name_len;
    cfw_status_t status;

    if (tracer == NULL || options == NULL || out == NULL ||
        options->name == NULL ||
        options->kind < CFW_SPAN_KIND_UNSPECIFIED ||
        options->kind > CFW_SPAN_KIND_CONSUMER) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *out = NULL;
    name_len = strlen(options->name);
    if (name_len == 0 || name_len > CFW_SPAN_NAME_MAX) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (tracer->free_count == 0) {
        return CFW_ERROR_NOMEM;
    }

    index = tracer->free_stack[--tracer->free_count];
    span = &tracer->slots[index];
    memset(span, 0, sizeof(*span));
    span->tracer = tracer;
    span->state = CFW_SPAN_OPEN;
    span->kind = options->kind;
    span->status = CFW_SPAN_STATUS_UNSET;
    memcpy(span->name, options->name, name_len + 1u);

    if (options->parent != NULL) {
        memcpy(span->trace_id, options->parent->trace_id, 16);
        span->flags = (uint8_t)((options->parent->flags |
                                 (options->flags & 0xFFu)) & 0xFFu);
    } else {
        status = cfw_random_bytes(span->trace_id, sizeof(span->trace_id));
        if (status != CFW_OK) {
            goto fail;
        }
        if (!cfw_span_id_nonzero(span->trace_id,
                                 sizeof(span->trace_id))) {
            span->trace_id[0] = 1;
        }
        span->flags = (uint8_t)(options->flags & 0xFFu);
    }
    status = cfw_random_bytes(span->span_id, sizeof(span->span_id));
    if (status != CFW_OK) {
        goto fail;
    }
    if (!cfw_span_id_nonzero(span->span_id, sizeof(span->span_id))) {
        span->span_id[0] = 1;
    }

    status = cfw_time_wall_now_ns(&span->start_unix_nano);
    if (status != CFW_OK) {
        goto fail;
    }

    *out = span;
    return CFW_OK;

fail:
    span->state = CFW_SPAN_FREE;
    tracer->free_stack[tracer->free_count++] = index;
    return status;
}

cfw_status_t cfw_span_context(const cfw_trace_span_t *span,
                              cfw_traceparent_t *out)
{
    if (span == NULL || out == NULL || span->state != CFW_SPAN_OPEN) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    out->version = 0;
    memcpy(out->trace_id, span->trace_id, sizeof(out->trace_id));
    memcpy(out->parent_id, span->span_id, sizeof(out->parent_id));
    out->flags = span->flags;
    return CFW_OK;
}

cfw_status_t cfw_span_set_attribute(cfw_trace_span_t *span, const char *key,
                                const cfw_span_attr_value_t *value)
{
    cfw_span_attr_slot_t *attr;
    size_t key_len;

    if (span == NULL || key == NULL || value == NULL ||
        span->state != CFW_SPAN_OPEN ||
        value->type < CFW_SPAN_ATTR_STRING ||
        value->type > CFW_SPAN_ATTR_DOUBLE) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    key_len = strlen(key);
    if (key_len == 0 || key_len > CFW_SPAN_ATTR_KEY_MAX) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (span->attr_count >= CFW_SPAN_MAX_ATTRIBUTES) {
        return CFW_ERROR_NOMEM;
    }
    if (value->type == CFW_SPAN_ATTR_STRING) {
        if (value->as.string.size > CFW_SPAN_ATTR_STRING_MAX) {
            return CFW_ERROR_OVERFLOW;
        }
        if (value->as.string.size != 0 &&
            value->as.string.data == NULL) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }

    attr = &span->attrs[span->attr_count++];
    memset(attr, 0, sizeof(*attr));
    memcpy(attr->key, key, key_len + 1u);
    attr->type = value->type;
    switch (value->type) {
    case CFW_SPAN_ATTR_STRING:
        attr->string_len = value->as.string.size;
        if (value->as.string.size != 0) {
            memcpy(attr->as.string, value->as.string.data,
                   value->as.string.size);
        }
        attr->as.string[value->as.string.size] = '\0';
        break;
    case CFW_SPAN_ATTR_BOOL:
        attr->as.boolean = value->as.boolean;
        break;
    case CFW_SPAN_ATTR_INT:
        attr->as.integer = value->as.integer;
        break;
    case CFW_SPAN_ATTR_DOUBLE:
        attr->as.real = value->as.real;
        break;
    }
    return CFW_OK;
}

cfw_status_t cfw_span_set_status(cfw_trace_span_t *span,
                                 cfw_span_status_code_t code,
                                 const char *message, size_t message_len)
{
    size_t copy_len;

    if (span == NULL || span->state != CFW_SPAN_OPEN ||
        code < CFW_SPAN_STATUS_UNSET || code > CFW_SPAN_STATUS_ERROR ||
        (message == NULL && message_len != 0)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    span->status = code;
    copy_len = message_len;
    if (copy_len > CFW_SPAN_STATUS_MESSAGE_MAX) {
        copy_len = CFW_SPAN_STATUS_MESSAGE_MAX;
    }
    if (copy_len != 0) {
        memcpy(span->status_message, message, copy_len);
    }
    span->status_message[copy_len] = '\0';
    span->status_message_len = copy_len;
    return CFW_OK;
}

cfw_status_t cfw_span_end(cfw_trace_span_t *span)
{
    cfw_tracer_t *tracer;
    size_t index;
    cfw_status_t status;

    if (span == NULL || span->state != CFW_SPAN_OPEN) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    status = cfw_time_wall_now_ns(&span->end_unix_nano);
    if (status != CFW_OK) {
        return status;
    }
    tracer = span->tracer;
    index = (size_t)(span - tracer->slots);
    span->state = CFW_SPAN_READY;
    return cfw_tracer_push_ready(tracer, index);
}

cfw_status_t cfw_tracer_drain(cfw_tracer_t *tracer, cfw_span_visit_fn fn,
                              void *user)
{
    cfw_trace_span_t *span;
    cfw_span_record_t record;
    cfw_span_attribute_t attrs[CFW_SPAN_MAX_ATTRIBUTES];
    cfw_status_t status;
    size_t i;

    if (tracer == NULL || fn == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    while (tracer->ready_count != 0) {
        size_t index = tracer->ready[tracer->ready_head];
        span = &tracer->slots[index];

        memset(&record, 0, sizeof(record));
        record.context.version = 0;
        memcpy(record.context.trace_id, span->trace_id,
               sizeof(record.context.trace_id));
        memcpy(record.context.parent_id, span->span_id,
               sizeof(record.context.parent_id));
        record.context.flags = span->flags;
        record.name = span->name;
        record.start_unix_nano = span->start_unix_nano;
        record.end_unix_nano = span->end_unix_nano;
        record.kind = span->kind;
        record.status = span->status;
        record.status_message =
            span->status_message_len != 0 ? span->status_message : NULL;
        record.attribute_count = span->attr_count;
        if (span->attr_count != 0) {
            for (i = 0; i < span->attr_count; i++) {
                const cfw_span_attr_slot_t *sa = &span->attrs[i];
                cfw_span_attribute_t *da = &attrs[i];
                da->key = sa->key;
                da->value.type = sa->type;
                switch (sa->type) {
                case CFW_SPAN_ATTR_STRING:
                    da->value.as.string.data = sa->as.string;
                    da->value.as.string.size = sa->string_len;
                    break;
                case CFW_SPAN_ATTR_BOOL:
                    da->value.as.boolean = sa->as.boolean;
                    break;
                case CFW_SPAN_ATTR_INT:
                    da->value.as.integer = sa->as.integer;
                    break;
                case CFW_SPAN_ATTR_DOUBLE:
                    da->value.as.real = sa->as.real;
                    break;
                }
            }
            record.attributes = attrs;
        }

        status = fn(&record, user);
        if (status != CFW_OK) {
            return status;
        }
        tracer->ready_head =
            (tracer->ready_head + 1u) % tracer->max_spans;
        tracer->ready_count--;
        span->state = CFW_SPAN_FREE;
        span->attr_count = 0;
        tracer->free_stack[tracer->free_count++] = index;
    }
    return CFW_OK;
}
