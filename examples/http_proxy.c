/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * L7 HTTP/1.1 reverse proxy built on cfw/http_proxy.h (ADR 0096).
 *
 * Accepts downstream HTTP/1.1 connections, forwards each request to
 * one of the configured upstreams (round-robin by default), rewrites
 * hop-by-hop headers, injects X-Forwarded-For, and streams the
 * upstream response back downstream (ADR 0097). Upstreams that keep
 * failing transport-level exchanges are skipped for a cooldown
 * (ADR 0099); least-connections scheduling is available via
 * options.least_connections (ADR 0098).
 *
 * Usage: cfw_example_http_proxy [listen_port] [upstream_host:port ...]
 * Default: listen 8080, upstreams 127.0.0.1:8001 and 127.0.0.1:8002.
 * Pair with two cfw_example_minimal_server (or any HTTP/1.1 server)
 * instances on the upstream ports.
 */

#include <cfw/cfw.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CFW_PROXY_MAX_UPSTREAMS 8

int main(int argc, char **argv)
{
    uint16_t port = 8080;
    cfw_http_proxy_t *proxy = NULL;
    cfw_http_proxy_options_t opts;
    cfw_http_proxy_upstream_t upstreams[CFW_PROXY_MAX_UPSTREAMS];
    size_t upstream_count = 0;
    int parsed_upstreams = 0;
    int argi;
    cfw_status_t status;

    memset(&opts, 0, sizeof(opts));
    memset(upstreams, 0, sizeof(upstreams));

    if (argc > 1) {
        long parsed = strtol(argv[1], NULL, 10);
        if (parsed <= 0 || parsed > 65535) {
            fprintf(stderr, "usage: %s [listen_port] "
                            "[upstream_host:port ...]\n",
                    argv[0]);
            return 2;
        }
        port = (uint16_t)parsed;
        argi = 2;
    } else {
        argi = 1;
    }

    /* Upstreams: "host:port" arguments, or the two localhost defaults. */
    if (argi < argc) {
        parsed_upstreams = 1;
        for (; argi < argc &&
               upstream_count < CFW_PROXY_MAX_UPSTREAMS;
             argi++) {
            const char *spec = argv[argi];
            const char *colon = strrchr(spec, ':');
            long up_port;
            size_t host_len;
            char *host;
            if (colon == NULL || colon == spec) {
                fprintf(stderr, "bad upstream spec '%s' "
                                "(want host:port)\n",
                        spec);
                return 2;
            }
            up_port = strtol(colon + 1, NULL, 10);
            if (up_port <= 0 || up_port > 65535) {
                fprintf(stderr, "bad upstream port in '%s'\n", spec);
                return 2;
            }
            host_len = (size_t)(colon - spec);
            host = malloc(host_len + 1u);
            if (host == NULL) {
                return 1;
            }
            memcpy(host, spec, host_len);
            host[host_len] = '\0';
            upstreams[upstream_count].host = host;
            upstreams[upstream_count].port = (uint16_t)up_port;
            upstreams[upstream_count].tls_ctx = NULL;
            upstream_count++;
        }
        if (argi < argc) {
            fprintf(stderr, "too many upstreams (max %d)\n",
                    CFW_PROXY_MAX_UPSTREAMS);
            return 2;
        }
    } else {
        upstreams[0].host = "127.0.0.1";
        upstreams[0].port = 8001;
        upstreams[1].host = "127.0.0.1";
        upstreams[1].port = 8002;
        upstream_count = 2;
    }

    opts.host = NULL;      /* wildcard listen address */
    opts.ipv6 = 0;
    opts.port = port;
    opts.upstreams = upstreams;
    opts.upstream_count = upstream_count;
    opts.max_connections = 256;
    /* Upstream TLS: set upstreams[i].tls_ctx to a client-role
     * cfw_tls_ctx_t (cfw_tls_ctx_create) for HTTPS upstreams. */
    opts.client_options.keep_alive = 1; /* pool upstream conns */
    opts.max_request_body_size = 4u * 1024u * 1024u;
    /* opts.least_connections = 1;      // ADR 0098 scheduling */

    status = cfw_http_proxy_create(&proxy, &opts);
    if (status != CFW_OK) {
        fprintf(stderr, "cfw_http_proxy_create failed: %s\n",
                cfw_status_string(status));
        return 1;
    }

    fprintf(stderr,
            "cfw http_proxy listening on :%u -> %zu upstream(s)\n",
            (unsigned)cfw_http_proxy_port(proxy), upstream_count);

    status = cfw_http_proxy_run(proxy);
    if (status != CFW_OK) {
        fprintf(stderr, "cfw_http_proxy_run failed: %s\n",
                cfw_status_string(status));
    }

    cfw_http_proxy_destroy(proxy);
    if (parsed_upstreams) {
        while (upstream_count-- != 0) {
            free((void *)upstreams[upstream_count].host);
        }
    }
    return status == CFW_OK ? 0 : 1;
}
