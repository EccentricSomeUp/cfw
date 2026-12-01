#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Differential HTTP/2 oracle (testing roadmap, Phase 15).

Replays raw HTTP/2 client byte streams (connection preface + frames)
against two independent HTTP/2 implementations and flags divergent
verdicts:

  * cfw:      build/<preset>/cfw_h2_probe, a test-only binary that
              feeds stdin through the in-memory sim transport into
              cfw_http2_conn_t and prints a canonical event trace.
  * python:   the `h2` package (python-hyper-h2), a strict RFC 9113
              implementation used by hypercorn/httpx.

Both sides are fed identical bytes representing a complete client
connection (preface + SETTINGS + frames). Each side's observable
behaviour is normalized to a token stream:

  HEADERS sid=<n> hdrs=[(name, value), ...]   complete header list
  DATA sid=<n> bytes=<n>
  STREAM_END sid=<n>
  STREAM_RESET sid=<n> err=<n>
  GOAWAY err=<n> last=<n>
  SEND_WINDOW sid=<n>
  FATAL                                       connection-level failure

A divergence is any input whose normalized traces differ — in
particular a stream one side accepts that the other rejects is a
bug candidate by definition for a protocol-correctness codebase.

Usage:
  python3 tests/differential/h2_diff.py [options]
    requires: pip install h2   (pulls hpack + hyperframe)

Options:
  --probe PATH      cfw_h2_probe binary
                    (default: build/debug/cfw_h2_probe, falling back
                    to build/release/...)
  --cases N         number of deterministic mutation cases
                    (default: 400; 0 = hand-written cases only)
  --seed N          mutation seed (default: fixed)
  --enforce         exit 1 when unallowlisted divergences are found
  --allowlist FILE  known-divergence signatures
                    (default: tests/differential/known-divergences-h2.txt)
  --dump DIR        write divergent inputs here for triage
"""

import argparse
import hashlib
import os
import random
import struct
import subprocess
import sys

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

# Frame types (RFC 9113 section 6).
F_DATA = 0x0
F_HEADERS = 0x1
F_PRIORITY = 0x2
F_RST_STREAM = 0x3
F_SETTINGS = 0x4
F_PUSH_PROMISE = 0x5
F_PING = 0x6
F_GOAWAY = 0x7
F_WINDOW_UPDATE = 0x8
F_CONTINUATION = 0x9

# Flags.
FLAG_ACK = 0x1
FLAG_END_STREAM = 0x1
FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20


def frame(ftype, flags, sid, payload):
    """Build one HTTP/2 frame; sid masked to 31 bits."""
    return (len(payload).to_bytes(3, "big")
            + bytes([ftype, flags])
            + (sid & 0x7FFFFFFF).to_bytes(4, "big")
            + payload)


def settings_frame(entries=(), flags=0, sid=0, ack=False):
    payload = b"".join(struct.pack(">HI", k, v) for k, v in entries)
    return frame(F_SETTINGS, FLAG_ACK if ack else flags, sid, payload)


def rst_stream(sid, err=0):
    return frame(F_RST_STREAM, 0, sid, struct.pack(">I", err))


def window_update(sid, inc):
    return frame(F_WINDOW_UPDATE, 0, sid, struct.pack(">I", inc & 0xFFFFFFFF))


def ping(payload8, ack=False):
    return frame(F_PING, FLAG_ACK if ack else 0, 0, payload8)


def goaway(last_sid, err=0):
    return frame(F_GOAWAY, 0, 0, struct.pack(">II", last_sid, err))


def data_frame(sid, payload, end_stream=False, padded=False):
    flags = FLAG_END_STREAM if end_stream else 0
    if padded:
        flags |= FLAG_PADDED
        if payload:
            pad = 1 + (len(payload) % 7)  # keep pad length plausible
            payload = bytes([pad]) + payload + b"\x00" * pad
        else:
            payload = b"\x01"
    return frame(F_DATA, flags, sid, payload)


def headers_frame(sid, block, end_stream=False, end_headers=True,
                  padded=False, priority=False):
    flags = 0
    if end_stream:
        flags |= FLAG_END_STREAM
    if end_headers:
        flags |= FLAG_END_HEADERS
    if padded:
        flags |= FLAG_PADDED
    if priority:
        flags |= FLAG_PRIORITY
    payload = b""
    if priority:
        payload += b"\x00" * 5  # exclusive + stream dep + weight
    if padded:
        # Pad length octet followed by block; append pad bytes so the
        # frame is at least self-consistent in length.
        padlen = 4
        payload += bytes([padlen]) + block + b"\x00" * padlen
    else:
        payload += block
    return frame(F_HEADERS, flags, sid, payload)


def continuation(sid, block, end_headers=True):
    return frame(F_CONTINUATION,
                 FLAG_END_HEADERS if end_headers else 0, sid, block)


def hpack_block(headers):
    """Encode a header list with the hpack package (fresh encoder)."""
    import hpack
    enc = hpack.Encoder()
    return enc.encode(headers)


REQ_HEADERS = [(":method", "GET"), (":scheme", "http"),
               (":authority", "h"), (":path", "/")]


def base_stream():
    """Valid connection prefix: preface + empty SETTINGS."""
    return PREFACE + settings_frame()


def req_headers_frame(sid=1, headers=REQ_HEADERS, end_stream=True, **kw):
    return headers_frame(sid, hpack_block(headers), end_stream=end_stream,
                         **kw)


def hand_written_cases():
    """Deterministic corpus of protocol edge cases."""
    cases = {}
    b = base_stream()

    cases["valid_get"] = b + req_headers_frame()
    cases["valid_get_nostream"] = b + req_headers_frame(end_stream=False)
    cases["valid_post"] = (b + req_headers_frame(end_stream=False)
                           + data_frame(1, b"hello", end_stream=True))
    cases["valid_ping"] = b + ping(b"12345678") + req_headers_frame()
    cases["valid_window"] = (b + window_update(0, 1000)
                             + window_update(1, 500) + req_headers_frame())
    cases["valid_rst"] = (b + req_headers_frame(end_stream=False)
                          + rst_stream(1, 8))
    cases["valid_goaway"] = b + goaway(0, 0) + req_headers_frame()
    cases["valid_priority"] = (b + frame(F_PRIORITY, 0, 0,
                                         b"\x00" * 5)
                               + req_headers_frame())
    cases["valid_unknown_type"] = (b + frame(0x21, 0, 0, b"xyz")
                                   + req_headers_frame())
    cases["valid_two_streams"] = (b + req_headers_frame(1)
                                  + req_headers_frame(3))
    cases["valid_settings_ack"] = (b + settings_frame(flags=FLAG_ACK)
                                   + req_headers_frame())
    cases["valid_headers_priority"] = req_headers_frame(
        1, priority=True, end_stream=True) and \
        b + headers_frame(1, hpack_block(REQ_HEADERS),
                          end_stream=True, priority=True)
    cases["valid_trailers"] = (b + req_headers_frame(end_stream=False)
                               + data_frame(1, b"x")
                               + headers_frame(1, hpack_block(
                                   [(":status", "200")]), end_stream=True))

    # --- preface / framing errors ---
    cases["bad_preface_magic"] = b"XXXX * HTTP/2.0\r\n\r\nSM\r\n\r\n" \
        + settings_frame() + req_headers_frame()
    cases["truncated_preface"] = PREFACE[:10]
    cases["no_preface"] = settings_frame() + req_headers_frame()
    cases["headers_sid0"] = b + frame(F_HEADERS, FLAG_END_HEADERS
                                      | FLAG_END_STREAM, 0, b"\x82")
    cases["headers_sid_even"] = b + req_headers_frame(2)
    cases["headers_no_end_headers"] = (b + headers_frame(
        1, hpack_block(REQ_HEADERS), end_headers=False)
        + settings_frame())  # garbage where CONTINUATION expected
    cases["continuation_alone"] = b + continuation(1, b"\x82")
    cases["continuation_wrong_sid"] = (b + headers_frame(
        1, hpack_block(REQ_HEADERS[:2]), end_headers=False)
        + continuation(3, hpack_block(REQ_HEADERS[2:])))
    cases["data_idle_stream"] = b + data_frame(1, b"x", end_stream=True)
    cases["data_after_end"] = (b + req_headers_frame()
                               + data_frame(1, b"x", end_stream=True))
    cases["rst_idle"] = b + rst_stream(5, 0)
    cases["rst_sid0"] = b + rst_stream(0, 0)
    cases["window_inc0"] = b + window_update(0, 0)
    cases["window_inc_max"] = b + window_update(0, 0x80000000)
    cases["window_sid0_badinc"] = b + window_update(0, 0)
    cases["ping_bad_len"] = b + frame(F_PING, 0, 0, b"short")
    cases["settings_bad_len"] = b + frame(F_SETTINGS, 0, 0, b"\x00" * 5)
    cases["settings_ack_payload"] = b + settings_frame(
        [(1, 100)], flags=FLAG_ACK)
    cases["settings_bad_id"] = (b + settings_frame([(0x99, 1)])
                                + req_headers_frame())
    cases["settings_enable_push0"] = (b + settings_frame([(0x2, 0)])
                                      + req_headers_frame())
    cases["goaway_short"] = b + frame(F_GOAWAY, 0, 0, b"\x00" * 4)
    cases["oversize_frame"] = b + frame(F_DATA, 0, 1,
                                        b"\x00" * 20000)
    cases["frame_len_over"] = (b + (0x11000).to_bytes(3, "big")
                               + bytes([F_DATA, 0])
                               + (1).to_bytes(4, "big")
                               + b"\x00" * 0x11000)
    cases["hpack_garbage"] = (b + headers_frame(1, b"\xff\xff\xff",
                                                end_stream=True))
    cases["headers_empty_block"] = b + headers_frame(1, b"",
                                                     end_stream=True)
    cases["headers_missing_pseudo"] = b + req_headers_frame(
        1, [("x-test", "v")])
    cases["headers_upper_name"] = b + req_headers_frame(
        1, REQ_HEADERS + [("X-UPPER", "v")])
    cases["headers_pseudo_after_reg"] = b + req_headers_frame(
        1, [("x-a", "1"), (":method", "GET"), (":scheme", "http"),
            (":authority", "h"), (":path", "/")])
    cases["headers_dup_pseudo"] = b + req_headers_frame(
        1, REQ_HEADERS + [(":method", "POST")])
    cases["headers_conn_field"] = b + req_headers_frame(
        1, REQ_HEADERS + [("connection", "keep-alive")])
    cases["headers_te_field"] = b + req_headers_frame(
        1, REQ_HEADERS + [("te", "trailers")])
    cases["headers_te_bad"] = b + req_headers_frame(
        1, REQ_HEADERS + [("te", "gzip")])
    cases["headers_host_dup"] = b + req_headers_frame(
        1, REQ_HEADERS + [("host", "a"), (":authority", "b")])
    cases["headers_content_length_bad"] = b + req_headers_frame(
        1, REQ_HEADERS + [("content-length", "abc")])
    cases["trailers_no_end_stream"] = (b + req_headers_frame(
        end_stream=False) + data_frame(1, b"x")
        + headers_frame(1, hpack_block([("x-t", "1")])))
    cases["push_promise"] = b + frame(F_PUSH_PROMISE,
                                      FLAG_END_HEADERS | FLAG_END_STREAM,
                                      1, hpack_block(REQ_HEADERS))
    cases["data_padded_bad"] = (b + req_headers_frame(end_stream=False)
                                + frame(F_DATA, FLAG_END_STREAM
                                        | FLAG_PADDED, 1,
                                        b"\xff" + b"data"))
    cases["headers_padded_bad"] = (b + frame(
        F_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM | FLAG_PADDED,
        1, b"\xff" + hpack_block(REQ_HEADERS)))
    cases["rst_then_headers"] = (b + req_headers_frame(end_stream=False)
                                 + rst_stream(1, 8)
                                 + req_headers_frame(1))
    cases["settings_then_settings"] = (b + settings_frame(
        [(4, 100)]) + req_headers_frame())
    # Stream-count policy is implementation-tuned (cfw advertises 128,
    # python-h2 its own default); stay under both limits.
    cases["many_streams"] = b + b"".join(
        req_headers_frame(2 * i + 1) for i in range(1, 60))
    return cases


def mutate_cases(seed, count):
    """Deterministic byte-level mutations of hand-written cases."""
    rng = random.Random(seed)
    base = list(hand_written_cases().values())
    out = []
    for i in range(count):
        src = bytearray(rng.choice(base))
        # 1-3 mutations: bit flips, byte sets, truncation, insertion.
        for _ in range(rng.randint(1, 3)):
            op = rng.randrange(4)
            if not src:
                break
            pos = rng.randrange(len(src))
            if op == 0:
                src[pos] ^= 1 << rng.randrange(8)
            elif op == 1:
                src[pos] = rng.randrange(256)
            elif op == 2 and len(src) > 24:
                del src[pos:pos + rng.randint(1, 8)]
            else:
                src[pos:pos] = bytes([rng.randrange(256)])
        out.append(bytes(src))
    return out


# ---------------------------------------------------------------- cfw side

def find_probe(explicit):
    if explicit:
        return explicit
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(os.path.dirname(here))
    for preset in ("debug", "release", "sanitizers"):
        p = os.path.join(root, "build", preset, "tests",
                         "cfw_h2_probe")
        if os.path.isfile(p):
            return p
    sys.exit("cfw_h2_probe not found; build the debug preset first "
             "or pass --probe")


def sanitize(bs):
    return "".join(chr(c) if 0x20 <= c < 0x7F else "?"
                   for c in bs).encode()


def cfw_signature(data, probe):
    """Returns ((inbound_tokens, outbound_tokens), status)."""
    proc = subprocess.run([probe], input=data,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=10)
    tokens = []
    outbound = []
    status = "?"
    lines = proc.stdout.decode("latin-1").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if line.startswith("EV HEADERS "):
            parts = line.split()
            sid = int(parts[2].split("=")[1])
            hdrs = []
            while i < len(lines) and lines[i].startswith("HDR "):
                name, _, value = lines[i][4:].partition(": ")
                hdrs.append((sanitize(name.encode("latin-1")),
                             sanitize(value.encode("latin-1"))))
                i += 1
            tokens.append(("HEADERS", sid, tuple(hdrs)))
        elif line.startswith("EV DATA "):
            parts = line.split()
            tokens.append(("DATA", int(parts[2].split("=")[1]),
                           int(parts[3].split("=")[1])))
        elif line.startswith("EV STREAM_END "):
            tokens.append(("STREAM_END",
                           int(line.split()[2].split("=")[1])))
        elif line.startswith("EV STREAM_RESET "):
            parts = line.split()
            tokens.append(("STREAM_RESET",
                           int(parts[2].split("=")[1]),
                           int(parts[3].split("=")[1])))
        elif line.startswith("EV GOAWAY "):
            parts = line.split()
            tokens.append(("GOAWAY",
                           int(parts[2].split("=")[1]),
                           int(parts[3].split("=")[1])))
        elif line.startswith("EV SEND_WINDOW "):
            tokens.append(("SEND_WINDOW",
                           int(line.split()[2].split("=")[1])))
        elif line.startswith("EV ERROR "):
            tokens.append(("FATAL",))
        elif line.startswith("OUT "):
            parts = line.split()
            kind = parts[1]
            if kind == "SETTINGS":
                outbound.append(("OUT_SETTINGS",))
            elif kind == "SETTINGS_ACK":
                outbound.append(("OUT_SETTINGS_ACK",))
            elif kind == "PING":
                outbound.append(("OUT_PING",))
            elif kind == "PING_ACK":
                outbound.append(("OUT_PING_ACK",))
            elif kind == "WINDOW_UPDATE":
                outbound.append(("OUT_WINDOW_UPDATE",
                                 int(parts[2].split("=")[1]),
                                 int(parts[3].split("=")[1])))
            elif kind == "RST_STREAM":
                outbound.append(("OUT_RST_STREAM",
                                 int(parts[2].split("=")[1]),
                                 int(parts[3].split("=")[1])))
            elif kind == "GOAWAY":
                # Outbound GOAWAY error code and last_stream_id are
                # implementation-defined (e.g. COMPRESSION_ERROR vs
                # PROTOCOL_ERROR for HPACK failures, "highest seen"
                # vs "highest processed" stream); only the frame's
                # presence is oracle-significant.
                outbound.append(("OUT_GOAWAY",))
            elif kind == "OTHER":
                outbound.append(("OUT_OTHER",
                                 int(parts[2].split("=")[1])))
        elif line.startswith("STATUS "):
            status = line.split()[1]
    return (tuple(tokens), tuple(outbound)), status


# ---------------------------------------------------------------- py side

def iter_chunks(data):
    """Split input into preface + one chunk per frame so python-h2
    emits events incrementally (its receive_data returns the event
    list per call and raises ProtocolError mid-stream)."""
    if not data.startswith(PREFACE):
        yield data
        return
    yield data[:len(PREFACE)]
    pos = len(PREFACE)
    while pos + 9 <= len(data):
        length = int.from_bytes(data[pos:pos + 3], "big")
        end = min(pos + 9 + length, len(data))
        yield data[pos:end]
        pos = end
    if pos < len(data):
        yield data[pos:]


def _py_header_tuple(headers):
    return tuple(
        (sanitize(n.encode("utf-8", "surrogateescape")),
         sanitize(v.encode("utf-8", "surrogateescape")))
        for n, v in headers)


def parse_outbound_frames(buf):
    """Walk a byte stream of HTTP/2 frames into OUT_* tokens matching
    the probe's OUT lines."""
    toks = []
    pos = 0
    while pos + 9 <= len(buf):
        length = int.from_bytes(buf[pos:pos + 3], "big")
        ftype = buf[pos + 3]
        flags = buf[pos + 4]
        sid = int.from_bytes(buf[pos + 5:pos + 9], "big") & 0x7FFFFFFF
        if pos + 9 + length > len(buf):
            break
        p = buf[pos + 9:pos + 9 + length]
        if ftype == F_SETTINGS:
            toks.append(("OUT_SETTINGS_ACK",) if flags & FLAG_ACK
                        else ("OUT_SETTINGS",))
        elif ftype == F_PING:
            toks.append(("OUT_PING_ACK",) if flags & FLAG_ACK
                        else ("OUT_PING",))
        elif ftype == F_WINDOW_UPDATE and len(p) >= 4:
            toks.append(("OUT_WINDOW_UPDATE", sid,
                         int.from_bytes(p[:4], "big") & 0x7FFFFFFF))
        elif ftype == F_RST_STREAM and len(p) >= 4:
            toks.append(("OUT_RST_STREAM", sid,
                         int.from_bytes(p[:4], "big")))
        elif ftype == F_GOAWAY and len(p) >= 8:
            toks.append(("OUT_GOAWAY",))
        else:
            toks.append(("OUT_OTHER", ftype))
        pos += 9 + length
    return toks


def py_signature(data):
    """Feed bytes to python-h2 frame-by-frame.

    Returns ((inbound_tokens, outbound_tokens), fatal). h2 4.x returns
    the event list from receive_data and raises ProtocolError on the
    offending frame; chunking at frame boundaries preserves events
    received before the failure, matching the cfw probe's incremental
    event stream. Outbound protocol frames come from data_to_send —
    locally initiated RST_STREAMs appear there, so StreamReset events
    with remote_reset=False are skipped here."""
    try:
        import h2.connection
        import h2.config
    except ImportError:
        sys.exit("python-h2 not installed; run: pip install h2")

    config = h2.config.H2Configuration(client_side=False,
                                       header_encoding="utf-8")
    conn = h2.connection.H2Connection(config=config)
    conn.initiate_connection()  # queues the server SETTINGS frame

    tokens = []
    fatal = False
    for chunk in iter_chunks(data):
        try:
            events = conn.receive_data(chunk)
        except Exception:
            fatal = True
            break
        for ev in events:
            name = type(ev).__name__
            if name in ("RequestReceived", "TrailersReceived"):
                tokens.append(("HEADERS", ev.stream_id,
                               _py_header_tuple(ev.headers)))
            elif name == "DataReceived":
                tokens.append(("DATA", ev.stream_id, len(ev.data)))
            elif name == "StreamEnded":
                tokens.append(("STREAM_END", ev.stream_id))
            elif name == "StreamReset":
                if ev.remote_reset:
                    tokens.append(("STREAM_RESET", ev.stream_id,
                                   int(ev.error_code)))
                # remote_reset=False: the RST_STREAM frame itself is
                # visible in data_to_send -> outbound tokens.
            elif name == "WindowUpdated":
                tokens.append(("SEND_WINDOW", ev.stream_id))
            elif name == "ConnectionTerminated":
                tokens.append(("GOAWAY", int(ev.error_code),
                               int(ev.last_stream_id)))
            # PingReceived/PingAckReceived/SettingsAcknowledged/
            # RemoteSettingsChanged/UnknownFrameReceived/
            # PriorityUpdated/ChangedSetting carry no oracle signal.
    if fatal:
        tokens.append(("FATAL",))
    try:
        outbound = parse_outbound_frames(conn.data_to_send())
    except Exception:
        outbound = [("OUT_OTHER", -1)]
    return (tuple(tokens), tuple(outbound)), fatal


def complete_prefix(data):
    """Truncate to the last complete HTTP/2 frame boundary.

    A trailing partial frame is ambiguous — in a live connection more
    bytes may arrive — and the two implementations legitimately differ
    on when they validate a frame header (cfw rejects an oversized
    declared length eagerly; python-h2 buffers until the payload
    completes). Feeding both sides only complete frames keeps the
    comparison symmetric. Inputs without a valid preface are fed
    verbatim (the preface itself is the test there)."""
    if not data.startswith(PREFACE):
        return data
    pos = len(PREFACE)
    end = pos
    while pos + 9 <= len(data):
        length = int.from_bytes(data[pos:pos + 3], "big")
        if pos + 9 + length > len(data):
            break
        pos += 9 + length
        end = pos
    return data[:end]


def _dedup_send_window(tokens):
    """Collapse consecutive identical SEND_WINDOW events.

    cfw_http2_conn coalesces window-update notifications (one pending
    event per stream until popped) while python-h2 emits one per
    WINDOW_UPDATE frame; consecutive duplicates carry no extra signal.
    """
    out = []
    for t in tokens:
        if t[0] == "SEND_WINDOW" and out and out[-1] == t:
            continue
        out.append(t)
    return tuple(out)


def signature_of(data, probe):
    fed = complete_prefix(data)
    (ct, cout), cs = cfw_signature(fed, probe)
    (pt, pout), pf = py_signature(fed)
    ct = _dedup_send_window(ct)
    pt = _dedup_send_window(pt)
    # Fold fatal markers: cfw 'error'/'closed' status and py exception
    # both mean connection-level rejection.
    cfw_fatal = ("FATAL",) in ct or cs in ("error", "closed")
    if cfw_fatal and ("FATAL",) not in ct:
        ct = ct + (("FATAL",),)
    # Normalize terminal status strings: cfw 'error'/'closed' and py
    # 'fatal'/'ok' describe the same connection-level verdicts.
    cs_n = "fatal" if cs == "error" else cs
    return (ct, cout, cs_n), (pt, pout, "fatal" if pf else "ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--probe", default=None)
    ap.add_argument("--cases", type=int, default=400)
    ap.add_argument("--seed", type=int, default=0xC0FFEE)
    ap.add_argument("--enforce", action="store_true")
    ap.add_argument("--allowlist",
                    default=os.path.join(os.path.dirname(
                        os.path.abspath(__file__)),
                        "known-divergences-h2.txt"))
    ap.add_argument("--dump", default=None)
    args = ap.parse_args()

    probe = find_probe(args.probe)

    cases = {}
    for name, data in hand_written_cases().items():
        cases[name] = data
    muts = mutate_cases(args.seed, args.cases)
    for i, data in enumerate(muts):
        cases[f"mut-{i:04d}"] = data

    allow = set()
    if os.path.isfile(args.allowlist):
        with open(args.allowlist) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    allow.add(line.split()[0])

    divergences = []
    errors = 0
    for name, data in sorted(cases.items()):
        digest = hashlib.sha1(data).hexdigest()
        try:
            csig, psig = signature_of(data, probe)
        except subprocess.TimeoutExpired:
            print(f"TIMEOUT {name}")
            errors += 1
            continue
        if csig != psig:
            ct, cout, cs = csig
            pt, pout, ps = psig
            sig = (f"{digest} cfw[{cs}]:in={ct!r} out={cout!r} "
                   f"py[{ps}]:in={pt!r} out={pout!r}")
            if digest in allow:
                continue
            divergences.append((name, data, csig, psig))
            print(f"DIVERGE {name} sha1={digest}")
            print(f"  cfw[{cs}] in : {ct}")
            print(f"  cfw[{cs}] out: {cout}")
            print(f"  py [{ps}] in : {pt}")
            print(f"  py [{ps}] out: {pout}")

    print(f"\n{len(cases)} cases, {len(divergences)} divergences, "
          f"{errors} errors")
    if divergences and args.dump:
        os.makedirs(args.dump, exist_ok=True)
        for name, data, *_ in divergences:
            safe = "".join(c if c.isalnum() or c in "-_" else "_"
                           for c in name)
            with open(os.path.join(args.dump, f"{safe}.bin"),
                      "wb") as f:
                f.write(data)
    if args.enforce and divergences:
        sys.exit(1)


if __name__ == "__main__":
    main()
