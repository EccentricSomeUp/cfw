/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_ROUTE_H
#define CFW_ROUTE_H

#include <cfw/arena.h>
#include <cfw/http.h>
#include <cfw/status.h>
#include <cfw/strview.h>
#include <cfw/uri.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Route table for HTTP request dispatch (see ADR 0026).
 *
 * Patterns look like "/users/:id/posts/:pid": literal segments match
 * case-sensitively, ":name" segments capture one nonempty path segment.
 * Routes are stored in a caller-provided arena and evaluated in
 * registration order; the first match wins.
 *
 * Path inputs must be the raw path portion of a request target (use
 * cfw_http_target_path to extract it); percent-encoding is preserved.
 * Parameter values stay percent-encoded — decode them with
 * cfw_route_param_decode (or cfw_uri_decode directly).
 */

typedef struct cfw_route_param {
    cfw_strview_t name;
    cfw_strview_t value;
} cfw_route_param_t;

typedef struct cfw_route cfw_route_t;

typedef struct cfw_router {
    cfw_arena_t *arena;
    cfw_route_t *head;
    size_t count;
} cfw_router_t;

typedef struct cfw_route_match {
    /* NULL when no route matched. */
    const cfw_route_t *route;
    /* Application data supplied at registration. */
    void *user;
    /* Opaque extension pointer supplied at registration (NULL for
     * routes added via cfw_router_add); interpretation is up to the
     * layer above the router (e.g. dispatch route bindings). */
    void *ex;
    /* Number of parameter entries written to the caller's params array. */
    size_t params_written;
    /* Total parameters declared by the matched route; may exceed
     * params_written when the caller's array was too small. */
    size_t param_count;
    /* When route is NULL, a bitmask (1u << cfw_http_method_t) of the
     * methods whose path pattern did match, for 405 reporting.
     * Always 0 when a route matched. */
    uint32_t allowed_methods;
} cfw_route_match_t;

CFW_API cfw_status_t cfw_router_init(cfw_router_t *router,
                                     cfw_arena_t *arena);

/* Registers a route. `method` of CFW_HTTP_METHOD_UNKNOWN matches any
 * method. The pattern must start with '/', contain no empty segments,
 * and use param names of [A-Za-z_][A-Za-z0-9_]*. Returns the route via
 * `out_route` when non-NULL. */
CFW_API cfw_status_t cfw_router_add(cfw_router_t *router,
                                    cfw_http_method_t method,
                                    const cfw_strview_t *pattern, void *user,
                                    const cfw_route_t **out_route);

/* Extended registration carrying an opaque extension pointer copied
 * verbatim into match->ex. cfw_router_add is equivalent to passing
 * ex=NULL. The router never interprets ex; consumers above the router
 * define its meaning (cfw dispatch treats a non-NULL ex as a
 * cfw_route_binding_t — routes registered this way must only be used
 * with cfw_dispatch_add_route or a compatible binding). */
CFW_API cfw_status_t cfw_router_add_ex(cfw_router_t *router,
                                       cfw_http_method_t method,
                                       const cfw_strview_t *pattern,
                                       void *user, void *ex,
                                       const cfw_route_t **out_route);

/* Finds the first route matching (method, path). Always returns CFW_OK
 * for valid arguments; inspect match->route for the result (NULL = 404).
 * Parameter values are written into `params` (up to `param_capacity`
 * entries) as strviews into `path`; they are retrievable via
 * cfw_route_match_param. Pass params=NULL/capacity=0 to skip extraction
 * — match->param_count still reports the route's total. */
CFW_API cfw_status_t cfw_router_match(const cfw_router_t *router,
                                      cfw_http_method_t method,
                                      const cfw_strview_t *path,
                                      cfw_route_param_t *params,
                                      size_t param_capacity,
                                      cfw_route_match_t *match);

/* Looks up a parameter by name (exact, case-sensitive) in a completed
 * match. `params`/`params_written` describe the array passed to
 * cfw_router_match. Returns CFW_OK and sets *value, or
 * CFW_ERROR_INVALID_ARGUMENT when absent or arguments invalid. */
CFW_API cfw_status_t cfw_route_match_param(
    const cfw_route_param_t *params, size_t params_written,
    const cfw_strview_t *name, cfw_strview_t *value);

/* Convenience wrapper: looks up `name` via cfw_route_match_param, then
 * percent-decodes the raw (still encoded) value into `dst` with
 * cfw_uri_decode. `flags` selects the decode rules — pass 0 for
 * generic values or CFW_URI_DECODE_REJECT_BACKSLASH etc. for
 * filesystem-bound values. Returns CFW_ERROR_INVALID_ARGUMENT when the
 * parameter is absent, arguments are invalid, the value is malformed,
 * or `dst` is too small (decoded length + 1). */
CFW_API cfw_status_t cfw_route_param_decode(
    const cfw_route_param_t *params, size_t params_written,
    const cfw_strview_t *name, char *dst, size_t cap, size_t *out_len,
    uint32_t flags);

CFW_API size_t cfw_router_count(const cfw_router_t *router);

/* Returns the registered pattern text of `route` (e.g. "/users/:id")
 * as a view into router-owned storage — valid while the router (and
 * its arena) lives. Returns CFW_ERROR_INVALID_ARGUMENT for NULL
 * arguments. Used by the audit hook's route_pattern field (ADR 0082)
 * for bounded-cardinality request grouping. */
CFW_API cfw_status_t cfw_route_pattern(const cfw_route_t *route,
                                      cfw_strview_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_ROUTE_H */
