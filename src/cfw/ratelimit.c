// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

#include <cfw/ratelimit.h>

#include <stdlib.h>
#include <string.h>

/* Tokens are tracked in fixed-point units of 1/1024 token so refill
 * math stays in integers (no floating point in the public path). */
#define CFW_RL_SCALE 1024ull
#define CFW_RL_NS_PER_SEC 1000000000ull
/* Refill math multiplies a sub-second remainder (<1e9 ns) by
 * rate_fp = rate*1024; capping the rate keeps that product bounded. */
#define CFW_RL_MAX_RATE 1000000ull
/* key_len sentinel marking an unused slot; max_key_size is validated
 * below this so a real key can never look empty. */
#define CFW_RL_EMPTY_KEY 0xFFFFu

typedef struct cfw_rl_slot {
    uint64_t tokens_fp; /* bucket level, tokens * CFW_RL_SCALE */
    int64_t last_ns;    /* monotonic ns of last refill */
    uint64_t tick;      /* LRU stamp, bumped on every take */
    uint16_t key_len;
    /* key bytes follow: max_key_size per slot, slots are stride apart */
} cfw_rl_slot_t;

struct cfw_ratelimit {
    size_t capacity;
    size_t max_key_size;
    size_t stride;
    uint64_t burst_fp;
    uint64_t rate_fp; /* refill_tokens_per_sec * CFW_RL_SCALE */
    uint64_t tick;
    size_t used;
    unsigned char *table;
};

static cfw_rl_slot_t *cfw_rl_slot_at(cfw_ratelimit_t *rl, size_t index)
{
    /* table is calloc'd (max_align) and stride is a multiple of the
     * slot alignment, so every slot is properly aligned. */
    return (cfw_rl_slot_t *)(void *)(rl->table + index * rl->stride);
}

static unsigned char *cfw_rl_key_at(cfw_rl_slot_t *slot)
{
    return (unsigned char *)(slot + 1);
}

static uint64_t cfw_rl_hash(const unsigned char *data, size_t size)
{
    /* FNV-1a 64-bit. */
    uint64_t h = 1469598103934665603ull;
    size_t i;
    for (i = 0; i < size; ++i) {
        h ^= data[i];
        h *= 1099511628211ull;
    }
    return h;
}

static int cfw_rl_key_eq(const cfw_rl_slot_t *slot,
                         const unsigned char *key, size_t key_len)
{
    return slot->key_len == key_len &&
           memcmp(cfw_rl_key_at((cfw_rl_slot_t *)slot), key, key_len) == 0;
}

cfw_status_t cfw_ratelimit_create(const cfw_ratelimit_options_t *options,
                                  cfw_ratelimit_t **out)
{
    cfw_ratelimit_t *rl;
    size_t i;

    if (options == NULL || out == NULL || options->capacity_entries == 0 ||
        options->burst_tokens == 0 || options->refill_tokens_per_sec == 0 ||
        options->refill_tokens_per_sec > CFW_RL_MAX_RATE ||
        options->max_key_size == 0 ||
        options->max_key_size >= CFW_RL_EMPTY_KEY ||
        options->burst_tokens > UINT64_MAX / CFW_RL_SCALE) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    rl = (cfw_ratelimit_t *)calloc(1, sizeof(*rl));
    if (rl == NULL) {
        return CFW_ERROR_NOMEM;
    }

    rl->capacity = options->capacity_entries;
    rl->max_key_size = options->max_key_size;
    /* Stride must keep every slot aligned for cfw_rl_slot_t access;
     * calloc returns max_align storage but an unaligned stride would
     * misalign slots past index 0. */
    rl->stride =
        (sizeof(cfw_rl_slot_t) + rl->max_key_size +
         (size_t)_Alignof(cfw_rl_slot_t) - 1u) /
        (size_t)_Alignof(cfw_rl_slot_t) *
        (size_t)_Alignof(cfw_rl_slot_t);
    if (rl->capacity > SIZE_MAX / rl->stride) {
        free(rl);
        return CFW_ERROR_OVERFLOW;
    }

    rl->table = (unsigned char *)calloc(rl->capacity, rl->stride);
    if (rl->table == NULL) {
        free(rl);
        return CFW_ERROR_NOMEM;
    }
    for (i = 0; i < rl->capacity; ++i) {
        cfw_rl_slot_at(rl, i)->key_len = CFW_RL_EMPTY_KEY;
    }

    rl->burst_fp = options->burst_tokens * CFW_RL_SCALE;
    rl->rate_fp = options->refill_tokens_per_sec * CFW_RL_SCALE;
    *out = rl;
    return CFW_OK;
}

void cfw_ratelimit_destroy(cfw_ratelimit_t *ratelimit)
{
    if (ratelimit == NULL) {
        return;
    }
    free(ratelimit->table);
    free(ratelimit);
}

/* Locates the slot for `key`: sets *index and *found. When the key is
 * absent, *index is the slot to claim (first empty in the probe, or
 * the LRU victim when the table is full). */
static void cfw_rl_find(cfw_ratelimit_t *rl, const unsigned char *key,
                        size_t key_len, size_t *index, int *found)
{
    uint64_t h = cfw_rl_hash(key, key_len);
    size_t start = (size_t)(h % rl->capacity);
    size_t first_empty = rl->capacity; /* SIZE_MAX-ish sentinel */
    size_t j;

    for (j = 0; j < rl->capacity; ++j) {
        size_t i = (start + j) % rl->capacity;
        cfw_rl_slot_t *slot = cfw_rl_slot_at(rl, i);

        if (slot->key_len == CFW_RL_EMPTY_KEY) {
            if (first_empty == rl->capacity) {
                first_empty = i;
            }
            break; /* no deletes: everything past here is empty too */
        }
        if (cfw_rl_key_eq(slot, key, key_len)) {
            *index = i;
            *found = 1;
            return;
        }
    }

    if (first_empty != rl->capacity) {
        *index = first_empty;
        *found = 0;
        return;
    }

    /* Table full: evict the least-recently-used slot. */
    {
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (j = 0; j < rl->capacity; ++j) {
            cfw_rl_slot_t *slot = cfw_rl_slot_at(rl, j);
            if (slot->tick < oldest) {
                oldest = slot->tick;
                victim = j;
            }
        }
        *index = victim;
        *found = 0;
    }
}

static void cfw_rl_init_slot(cfw_rl_slot_t *slot, const unsigned char *key,
                             size_t key_len, int64_t now_ns,
                             uint64_t burst_fp, uint64_t tick)
{
    slot->tokens_fp = burst_fp;
    slot->last_ns = now_ns;
    slot->tick = tick;
    slot->key_len = (uint16_t)key_len;
    memcpy(cfw_rl_key_at(slot), key, key_len);
}

cfw_status_t cfw_ratelimit_take(cfw_ratelimit_t *ratelimit,
                               const cfw_strview_t *key,
                               const cfw_timepoint_t *now,
                               cfw_ratelimit_result_t *result,
                               int64_t *retry_after_ms)
{
    cfw_rl_slot_t *slot;
    size_t index;
    int found;
    int64_t now_ns;
    int64_t elapsed_ns;
    uint64_t add_fp = 0;

    if (ratelimit == NULL || key == NULL || now == NULL || result == NULL ||
        key->size == 0 || key->size > ratelimit->max_key_size ||
        key->data == NULL || now->nanoseconds < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    cfw_rl_find(ratelimit, (const unsigned char *)key->data, key->size,
                &index, &found);
    slot = cfw_rl_slot_at(ratelimit, index);

    if (!found) {
        if (ratelimit->used < ratelimit->capacity) {
            ratelimit->used++;
        }
        cfw_rl_init_slot(slot, (const unsigned char *)key->data, key->size,
                         now->nanoseconds, ratelimit->burst_fp,
                         ++ratelimit->tick);
    }

    now_ns = now->nanoseconds;
    elapsed_ns = now_ns - slot->last_ns;
    if (elapsed_ns > 0) {
        uint64_t secs = (uint64_t)elapsed_ns / CFW_RL_NS_PER_SEC;
        uint64_t rem = (uint64_t)elapsed_ns % CFW_RL_NS_PER_SEC;

        /* add_fp = elapsed * rate_fp / 1e9, split to avoid overflow:
         * secs*rate_fp is bounded by uptime*rate*1024; rem*rate_fp
         * stays under 1e9 * 1e6 * 1024. */
        if (secs > UINT64_MAX / ratelimit->rate_fp) {
            add_fp = UINT64_MAX;
        } else {
            uint64_t whole = secs * ratelimit->rate_fp;
            uint64_t frac = rem * ratelimit->rate_fp / CFW_RL_NS_PER_SEC;
            add_fp = (whole > UINT64_MAX - frac) ? UINT64_MAX
                                                 : whole + frac;
        }

        if (add_fp >= ratelimit->burst_fp) {
            slot->tokens_fp = ratelimit->burst_fp;
        } else if (add_fp > 0 &&
                   slot->tokens_fp <= ratelimit->burst_fp - add_fp) {
            slot->tokens_fp += add_fp;
        } else if (add_fp > 0) {
            slot->tokens_fp = ratelimit->burst_fp;
        }
        slot->last_ns = now_ns;
    }

    slot->tick = ++ratelimit->tick;

    if (slot->tokens_fp >= CFW_RL_SCALE) {
        slot->tokens_fp -= CFW_RL_SCALE;
        *result = CFW_RATELIMIT_ALLOWED;
        return CFW_OK;
    }

    *result = CFW_RATELIMIT_DENIED;
    if (retry_after_ms != NULL) {
        uint64_t needed_fp = CFW_RL_SCALE - slot->tokens_fp;
        /* ms until needed_fp tokens accrue at rate_fp fp/sec:
         * ceil(needed_fp * 1000 / rate_fp). */
        uint64_t num = needed_fp * 1000u;
        uint64_t den = ratelimit->rate_fp;
        uint64_t ms = (num + den - 1u) / den;
        *retry_after_ms = ms > INT64_MAX ? INT64_MAX : (int64_t)ms;
    }
    return CFW_OK;
}
