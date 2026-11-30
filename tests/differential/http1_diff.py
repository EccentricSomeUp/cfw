#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Differential HTTP/1.x parser oracle (testing roadmap, Phase 15).

Replays raw byte streams from tests/fuzz/corpus against two
independent HTTP/1.x server implementations and flags divergent
accept/reject decisions:

  * cfw:      build/<preset>/cfw_example_catch_all_server, which
              answers 200 "ok" to every request that parses and lets
              the HTTP layer reject malformed input.
  * python:   a stdlib http.server reference implementation.

For each input both sides are probed over loopback TCP: bytes are
sent, the write side is half-closed, and the first response (or its
absence) is classified. Two implementations disagreeing on whether a
byte stream is a well-formed HTTP request is a bug candidate by
definition — for a smuggling-critical codebase that is the point.

Classification per side:
  ok       HTTP response with a 2xx status
  err      HTTP response with any other status
  garbage  bytes received but no parseable HTTP status line — e.g.
           Python's HTTP/0.9-style error bodies, which carry no
           status line; still counts as "responded" for the verdict
  closed   connection closed/reset before any response bytes
  timeout  no response within the probe timeout

A divergence is any input where the accept verdict differs: one side
answers 2xx ("ok") and the other does not. Reject *style* is not
compared — cfw's contract allows either a 400 response or a silent
close for unparseable input, and Python emits HTTP/0.9-style headerless
error bodies, so err/garbage/closed/timeout all mean "rejected" here.
What matters for a smuggling-critical parser is whether two
implementations agree a byte stream is a well-formed request at all.

Usage:
  python3 tests/differential/http1_diff.py [options]

Options:
  --cfw-bin PATH     catch-all server binary
                     (default: build/debug/cfw_example_catch_all_server,
                     falling back to build/release/...)
  --corpus DIR       seed corpus (default: tests/fuzz/corpus)
  --sample N         deterministic sample size (default: 400)
  --timeout SEC      per-probe timeout (default: 3)
  --enforce          exit 1 when unallowlisted divergences are found
  --allowlist FILE   known-divergence signatures
                     (default: tests/differential/known-divergences.txt)
  --dump DIR         write response heads of divergences here
"""

import argparse
import hashlib
import http.server
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

STATUS_RE = re.compile(rb"^HTTP/\d(?:\.\d)?\s+(\d{3})", re.MULTILINE)
MAX_READ = 256 * 1024


class OkHandler(http.server.BaseHTTPRequestHandler):
    """Reference endpoint: 200 "ok" for any parseable request.

    __getattr__ answers every do_<METHOD> lookup so unknown-but-legal
    methods get 200 instead of the default 501 — matching the cfw
    catch-all's "parsed => accepted" contract. HEAD still gets
    headers only, per RFC 9110.
    """

    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.request.settimeout(5)

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self._ok
        raise AttributeError(name)

    def _ok(self):
        body = b"" if self.command == "HEAD" else b"ok"
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


def classify(data: bytes, timed_out: bool):
    if not data:
        return ("timeout" if timed_out else "closed", None)
    # Scan every status line; 1xx responses are interim (100 Continue,
    # 103 Early Hints) and never the verdict. The first non-1xx status
    # decides; a stream of only 1xx then EOF is "interim".
    saw_1xx = False
    for m in STATUS_RE.finditer(data):
        status = int(m.group(1))
        if 100 <= status < 200:
            saw_1xx = True
            continue
        return ("ok" if 200 <= status < 300 else "err"), status
    if saw_1xx:
        return "interim", None
    # No status line at a line start: Python's HTTP/0.9-style error
    # bodies land here. Still counts as responded via verdict().
    return "garbage", None


def probe(port: int, payload: bytes, timeout: float):
    """Send payload, half-close, and classify the response."""
    timed_out = False
    try:
        with socket.create_connection(("127.0.0.1", port),
                                      timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)
            chunks = []
            total = 0
            while total < MAX_READ:
                try:
                    b = s.recv(65536)
                except socket.timeout:
                    timed_out = True
                    break
                if not b:
                    break
                chunks.append(b)
                total += len(b)
            return classify(b"".join(chunks), timed_out)
    except (ConnectionResetError, BrokenPipeError):
        return "closed", None
    except socket.timeout:
        return "timeout", None
    except OSError:
        return "closed", None


def accepted(cls):
    return cls == "ok"


def load_corpus(corpus_dir, sample):
    names = sorted(os.listdir(corpus_dir))
    files = [os.path.join(corpus_dir, n) for n in names
             if os.path.isfile(os.path.join(corpus_dir, n))]
    if sample and sample < len(files):
        files = random.Random(20240607).sample(files, sample)
    return files


def load_allowlist(path):
    sigs = set()
    if os.path.isfile(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    # Lines are "<sha1> <cfw_cls>:<status> <py_cls>:<status>"
                    # optionally followed by a "# reason" comment.
                    sigs.add(line.split("#", 1)[0].strip())
    return sigs


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cfw-bin")
    ap.add_argument("--corpus", default="tests/fuzz/corpus")
    ap.add_argument("--sample", type=int, default=400)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--enforce", action="store_true")
    ap.add_argument("--allowlist",
                    default="tests/differential/known-divergences.txt")
    ap.add_argument("--dump", default=None)
    args = ap.parse_args()

    root = os.getcwd()
    cfw_bin = args.cfw_bin
    if not cfw_bin:
        for preset in ("debug", "release"):
            cand = os.path.join(root, "build", preset,
                                "cfw_example_catch_all_server")
            if os.path.isfile(cand):
                cfw_bin = cand
                break
    if not cfw_bin or not os.path.isfile(cfw_bin):
        sys.exit("cfw_example_catch_all_server not found; build the "
                 "debug or release preset or pass --cfw-bin")

    # Python reference server on an ephemeral port.
    py_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                OkHandler)
    py_port = py_server.server_address[1]
    threading.Thread(target=py_server.serve_forever,
                     daemon=True).start()

    # cfw server on an ephemeral-ish fixed port range.
    cfw_port = 18100
    proc = None
    for _ in range(20):
        cfw_port += 1
        proc = subprocess.Popen(
            [cfw_bin, "127.0.0.1", str(cfw_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                with socket.create_connection(("127.0.0.1", cfw_port),
                                              timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            proc.kill()
            proc = None
            continue
        break
    if proc is None:
        py_server.shutdown()
        sys.exit("could not start cfw_example_catch_all_server")

    allowlist = load_allowlist(args.allowlist)
    if args.dump:
        os.makedirs(args.dump, exist_ok=True)

    divergences = []
    counts = {"agree": 0}
    files = load_corpus(os.path.join(root, args.corpus)
                        if not os.path.isabs(args.corpus) else args.corpus,
                        args.sample)
    t0 = time.time()
    try:
        for path in files:
            with open(path, "rb") as f:
                payload = f.read()
            if not payload or len(payload) > 65536:
                continue
            cfw_cls, cfw_st = probe(cfw_port, payload, args.timeout)
            py_cls, py_st = probe(py_port, payload, args.timeout)
            digest = hashlib.sha1(payload).hexdigest()

            divergent = accepted(cfw_cls) != accepted(py_cls)
            if divergent:
                sig = f"{digest} {cfw_cls}:{cfw_st} {py_cls}:{py_st}"
                entry = (os.path.basename(path), len(payload),
                         cfw_cls, cfw_st, py_cls, py_st, sig, digest)
                if sig in allowlist:
                    counts["agree"] += 1
                    continue
                divergences.append(entry)
                if args.dump:
                    with open(os.path.join(
                            args.dump, digest + ".bin"), "wb") as f:
                        f.write(payload)
            else:
                counts["agree"] += 1
    finally:
        proc.terminate()
        proc.wait(timeout=5)
        py_server.shutdown()

    for name, size, cc, cs, pc, ps, sig, _ in divergences:
        print(f"DIVERGE {name} ({size}B): "
              f"cfw={cc}:{cs} python={pc}:{ps}")
        print(f"  allowlist-signature: {sig}")

    print(f"\n{len(files)} inputs probed in {time.time()-t0:.1f}s: "
          f"{counts['agree']} agree, {len(divergences)} unallowlisted "
          f"divergences")

    if args.enforce and divergences:
        sys.exit(1)


if __name__ == "__main__":
    main()
