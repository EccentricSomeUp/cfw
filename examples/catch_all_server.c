/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Catch-all HTTP/1.x server: every well-formed request gets the same
 * 200 "ok" response regardless of method, path, or headers. Requests
 * that fail to parse are still rejected by the HTTP layer before
 * dispatch, so the server doubles as a wire-level oracle endpoint for
 * differential parser testing (tests/differential/).
 *
 * Usage: cfw_example_catch_all_server [host] [port]
 * Defaults: 127.0.0.1 8080
 */

#include <cfw/cfw.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cfw_status_t ok_response(cfw_request_t *req, cfw_response_t *res,
                                void *user)
{
    static const char body[] = "ok";
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    res->body.data = (const uint8_t *)body;
    res->body.size = sizeof(body) - 1;
    return CFW_OK;
}

/* Maps every dispatch-level outcome (unmatched route, policy
 * rejection, handler failure) to the same 200 response, so "the
 * request parsed" is the only variable under test. */
static void ok_error(cfw_request_t *req, cfw_response_t *res,
                     cfw_http_status_t status_hint, void *user)
{
    (void)req;
    (void)status_hint;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    res->body.data = (const uint8_t *)"ok";
    res->body.size = 2;
}

int main(int argc, char **argv)
{
    cfw_arena_t *arena;
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t dopt;
    cfw_server_options_t sopt;
    cfw_server_t server;
    const char *host = "127.0.0.1";
    unsigned long port = 8080;
    char *end = NULL;

    if (argc > 1) {
        host = argv[1];
    }
    if (argc > 2) {
        port = strtoul(argv[2], &end, 10);
        /* cfw_analyze: ignore NULL_DEREF — strtoul sets endptr, argv is NUL-terminated */
        if (end == argv[2] || *end != '\0' || port == 0 || port > 65535) {
            fprintf(stderr, "usage: %s [host] [port]\n", argv[0]);
            return 2;
        }
    }

    arena = cfw_arena_create(1u << 20);
    if (arena == NULL) {
        return 1;
    }

    if (cfw_router_init(&router, arena) != CFW_OK) {
        cfw_arena_destroy(arena);
        return 1;
    }

    memset(&dopt, 0, sizeof(dopt));
    dopt.router = &router;
    dopt.handler = ok_response;
    dopt.error_handler = ok_error;
    dopt.max_middleware = 4;
    if (cfw_dispatch_init(&dispatch, arena, &dopt) != CFW_OK) {
        cfw_arena_destroy(arena);
        return 1;
    }

    memset(&sopt, 0, sizeof(sopt));
    sopt.host = host;
    sopt.port = (uint16_t)port;
    sopt.dispatch = &dispatch;
    sopt.http.max_head_size = 16384;
    sopt.http.max_pending_size = 65536;
    sopt.max_out_size = 8192;
    sopt.max_connections = 64;
    sopt.max_headers = 64;
    sopt.max_params = 16;
    if (cfw_server_init(&server, &sopt) != CFW_OK) {
        cfw_arena_destroy(arena);
        return 1;
    }

    fprintf(stderr, "cfw catch-all server listening on http://%s:%u/\n",
            sopt.host, (unsigned)cfw_server_port(&server));

    cfw_server_run(&server); /* blocks; call cfw_server_stop() elsewhere */

    cfw_server_free(&server);
    cfw_arena_destroy(arena);
    return 0;
}
