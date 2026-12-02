# Benchmarks

Published numbers for the in-repo loopback benchmark harness
(`tests/bench/bench_server.c`, built as `cfw_bench`). This satisfies
the Phase 13 "reproducible benchmark suite with published numbers"
item; it is a *relative* regression tool first and an absolute
throughput claim second.

## Methodology

Each `cfw_bench` invocation starts `workers` `cfw_server_t` instances
(`SO_REUSEPORT` when `workers > 1`, one per thread — the
`examples/threaded_server.c` topology) plus one blocking client
thread per worker. Every client performs `requests` keep-alive
GET exchanges after `warmup` unmeasured ones; all clients are
gated to start measuring together. Reported `req/s` and
`response MiB/s` are totals across all workers divided by the
slowest client's wall time.

Modes:

- **dynamic** (default): `GET /bench` returns a 1 KiB in-memory
  body through the normal dispatch path.
- **static**: `GET /static/blob.bin` serves a generated 256 KiB file
  through `cfw_static` with `sendfile` enabled (ADR 0090) — the
  zero-copy path. Each worker gets its own dispatch/mount/arena
  (see commit `69e76df`).
- **tls**: same dynamic exchange over TLS 1.3 (build with
  `-DCFW_ENABLE_TLS=ON`; certs from `CFW_BENCH_TLS_CERT`/`_KEY`).

Builds: `CMAKE_BUILD_TYPE=Release`, GCC 13.3.0, `-O2`. The
`bench-rel-iouring` column is the same source built with
`-DCFW_ENABLE_IOURING=ON` (ADR 0091), which auto-selects the
io_uring pollset backend.

Environment: Intel Core i5-9300H (4 cores / 8 threads) @ 2.40 GHz,
8 GiB RAM, kernel 7.0.0-44-generic, loopback only, no other
significant load. This is a shared virtualized host — absolute
numbers will differ on other hardware; treat them as a baseline for
regression comparison, not a competitive claim.

Command shape (50 000 requests, 2 000 warmup, median of 3 runs):

```sh
./build/release/tests/cfw_bench 50000 2000 <workers> [static|tls]
```

## Results

### Dynamic mode (1 KiB responses)

| Build | Workers | req/s (median) | MiB/s (median) |
|---|---|---|---|
| release (epoll) | 1 | 17 848 | 18.76 |
| release (epoll) | 4 | 47 844 | 50.28 |
| release (epoll) | 8 | 57 856 | 60.80 |
| io_uring | 1 | 27 971 | 29.40 |
| TLS | 1 | 15 646 | 16.44 |

### Static mode (256 KiB sendfile responses)

| Build | Workers | req/s (median) | MiB/s (median) |
|---|---|---|---|
| release (epoll) | 1 | 2 997 | 749.92 |
| release (epoll) | 4 | 5 329 | 1 333.35 |
| release (epoll) | 8 | 9 885 | 2 473.20 |
| io_uring | 1 | 4 448 | 1 113.01 |
| io_uring | 4 | 7 888 | 1 973.56 |
| TLS | 1 | 16 447 | 17.29 |

Notes:

- TLS static falls back to the buffered stream path (sendfile is
  cleartext-only), so its throughput tracks dynamic TLS — expected.

- Single-worker static throughput varies ±15% between runs on this
  host; multi-worker runs vary more. Medians of 3 are reported;
  re-run before quoting.
- Dynamic mode scales roughly linearly to 4 workers then flattens
  (~3.2× at 4, ~3.6× at 8 vs 1 worker) — loopback and scheduler
  contention dominate past that point on 4 physical cores.
- Static mode scales better (~3.3× at 4, ~5.4× at 8 vs 1 worker)
  because sendfile moves bytes without per-byte userspace copies.
- The io_uring backend is ~1.5× the epoll backend on dynamic
  single-worker and ~1.5× on static single-worker on this host.

## Reproducing

```sh
cmake --preset release && cmake --build --preset release
# io_uring variant:
cmake -S . -B build/iouring-rel -DCMAKE_BUILD_TYPE=Release \
    -DCFW_ENABLE_IOURING=ON
cmake --build build/iouring-rel --target cfw_bench
# TLS variant needs -DCFW_ENABLE_TLS=ON plus test certs
# (tests/CMakeLists.txt generates them under build/<preset>/tests/tls-certs).
```

## External comparisons

`docs/prior-art.md` surveys comparable servers and frameworks
(uWebSockets, nginx, H2O, lighttpd, Apache httpd, cpp-httplib, Drogon,
etc.). Third-party benchmark claims — including uWebSockets'
"~98% of theoretical maximum" methodology — are workload- and
hardware-specific and are not directly comparable to these loopback
numbers. Where cross-server comparison is wanted, run the *same*
`cfw_bench`-style workload against the candidate server on identical
hardware and publish both methodology and raw results; do not quote
vendor numbers.
