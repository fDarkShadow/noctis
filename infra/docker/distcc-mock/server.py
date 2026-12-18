#!/usr/bin/env python3
"""distccd mock for CVE-2004-2687 (unauthenticated command execution).

Listens on the distcc port 3632 (raw protocol, no HTTP) and answers one
compilation job per connection, the way distccd does:

  client → DIST00000001 ARGC<n> ARGV<len><arg>... DOTI<len><source>
  server → DONE00000001 STAT<status> SERR<len><stderr> SOUT<len><stdout>
           DOTO<len><object>

Every token is 4 ASCII chars followed by an 8-hex-digit value.

  vuln:    distccd 2.x without --allow: argv[0] is not checked, so a job whose
           command line is `sh -c '<cmd>' ...` runs <cmd> and its stdout comes
           back in SOUT. The mock does not spawn a shell: it only understands the
           benign probe `echo <word>$((A*B))` and evaluates it the way sh would.
  patched: distcc 3.2rc1+ (compiler whitelist): `sh` is refused. Like a real
           distccd 3.4 (checked by hand), it logs "sh not in ... whitelist"
           and closes the connection without sending any reply. The whitelisted
           compiler `cc` still runs (used by the detection feed).
  other:   not distcc: the port answers every connection with an SMTP greeting
           (the detection feed must stay clean).
"""
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = os.environ.get("DISTCC_MODE", "patched")
VULN_MODE = MODE == "vuln"
PORT = int(os.environ.get("DISTCC_PORT", "3632"))

ECHO_ARITH = re.compile(r"^echo ([A-Za-z0-9_]*)\$\(\((\d+)\*(\d+)\)\)$")


def tok(name: bytes, value: bytes) -> bytes:
    return name + b"%08x" % len(value) + value


def read_exact(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def read_token(conn: socket.socket):
    head = read_exact(conn, 12)
    return head[:4], int(head[4:], 16)


def read_job(conn: socket.socket):
    name, _ = read_token(conn)
    if name != b"DIST":
        raise ConnectionError("not a distcc job")
    name, argc = read_token(conn)
    if name != b"ARGC":
        raise ConnectionError("missing ARGC")
    argv = []
    for _ in range(argc):
        name, length = read_token(conn)
        if name != b"ARGV":
            raise ConnectionError("missing ARGV")
        argv.append(read_exact(conn, length).decode(errors="replace"))
    name, length = read_token(conn)
    if name != b"DOTI":
        raise ConnectionError("missing DOTI")
    read_exact(conn, length)
    return argv


def run_job(argv):
    """Return (status, stderr, stdout) for the job, or None to drop it."""
    if not VULN_MODE:
        if argv and argv[0] == "cc":
            return 0, b"", b""  # whitelisted compiler: the job runs
        return None  # compiler whitelist: job refused, connection closed
    if len(argv) >= 3 and argv[0] == "sh" and argv[1] == "-c":
        m = ECHO_ARITH.match(argv[2])
        if m:
            out = "%s%d\n" % (m.group(1), int(m.group(2)) * int(m.group(3)))
            return 0, b"", out.encode()
        return 0, b"", b""
    # Anything else is a "compiler" we don't have.
    return 0x7F00, ("distccd: %s: not found\n" % argv[0]).encode(), b""


def handle(conn: socket.socket) -> None:
    try:
        conn.settimeout(10)
        if MODE == "other":
            # not distcc: a line service that answers anything with a text line
            conn.sendall(b"220 mail ESMTP ready\r\n")
            return
        argv = read_job(conn)
        result = run_job(argv)
        if result is None:
            return
        status, err, out = result
        reply = (
            b"DONE00000001"
            + b"STAT%08x" % status
            + tok(b"SERR", err)
            + tok(b"SOUT", out)
            + tok(b"DOTO", b"")
        )
        conn.sendall(reply)
    except (OSError, ConnectionError, ValueError):
        pass
    finally:
        conn.close()


def serve_distcc() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    """HTTP:80/HTTPS:443 side (repo convention); the detection only uses distcc."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    threading.Thread(target=serve_distcc, daemon=True).start()
    if os.environ.get("DISTCC_ONLY") != "1":
        from mocklib import serve  # provided by noctis/py-mock-base
        serve(Handler, HTTPServer)
    else:
        threading.Event().wait()
