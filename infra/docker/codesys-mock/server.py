#!/usr/bin/env python3
"""CODESYS V2.3 Runtime System mock for CVE-2012-6068 (unauthenticated PLC shell).

Listens on the CODESYS gateway port 2455 (raw binary protocol, no HTTP) and
answers the PLC-browser shell frame that tools such as Digital Bond's
codesys-shell.py send:

  request  cc cc 01 00 <L:2> 00*10 01 00 00 00 23 <L:2> 00
           92 00 00 00 00 <command ASCII> 00        (L = len of the 92.. block)
  reply    cc cc 01 00 <len:2> 00*10 01 00 00 00 23 <len:2> 00 92 00 00
           04 00 00 00 <shell output ASCII>          (byte 27 = 0x04: last block)

The runtime only understands the length fields in its CPU's byte order:
CODESYS_ENDIAN=little (x86/ARM targets, default) or big (PowerPC targets). A
frame in the other byte order gets no reply, which is why a scanner has to try
both orders.

  vuln:    Runtime System 2.3.x / 2.4.x before the 2012 fix: the shell runs any
           command without a login. `?` returns the list of implemented
           commands ("?  show implemented commands", "pinf  show project
           information", ...).
  patched: fixed runtime with a login on the PLC shell: the command is not
           executed and the reply carries only a short refusal, no command list.
"""
import os
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

VULN_MODE = os.environ.get("CODESYS_MODE", "patched") == "vuln"
BIG_ENDIAN = os.environ.get("CODESYS_ENDIAN", "little") == "big"
PORT = int(os.environ.get("CODESYS_PORT", "2455"))

HELP = (
    "?          show implemented commands\n"
    "pinf       show project information\n"
    "tsk        show IEC task information\n"
    "dpt        show data pointer table\n"
    "ppt        show POU pointer table\n"
    "rdl        read memory (hex dump)\n"
    "reflect    reflect command line\n"
)


def word(n: int) -> bytes:
    return struct.pack(">H" if BIG_ENDIAN else "<H", n)


def parse_word(b: bytes) -> int:
    return struct.unpack(">H" if BIG_ENDIAN else "<H", b)[0]


def reply_frame(text: str) -> bytes:
    body = b"\x92\x00\x00\x04\x00\x00\x00" + text.encode()
    return (
        b"\xcc\xcc\x01\x00" + word(len(body)) + b"\x00" * 10
        + b"\x01\x00\x00\x00\x23" + word(len(body)) + b"\x00" + body
    )


def read_exact(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def handle(conn: socket.socket) -> None:
    try:
        conn.settimeout(10)
        while True:
            head = read_exact(conn, 24)
            if head[:2] != b"\xcc\xcc" or head[16:21] != b"\x01\x00\x00\x00\x23":
                return
            length = parse_word(head[4:6])
            if length == 0 or length > 1024 or parse_word(head[21:23]) != length:
                # Wrong byte order for this CPU: drop the rest of the frame, no reply.
                conn.settimeout(0.3)
                try:
                    conn.recv(4096)
                except socket.timeout:
                    pass
                conn.settimeout(10)
                continue
            body = read_exact(conn, length)
            if not body.startswith(b"\x92\x00\x00\x00\x00"):
                continue
            cmd = body[5:].split(b"\x00", 1)[0].decode(errors="replace").strip()
            if not VULN_MODE:
                conn.sendall(reply_frame("Login required\n"))
            elif cmd == "?":
                conn.sendall(reply_frame(HELP))
            else:
                conn.sendall(reply_frame("Unknown command\n"))
    except (OSError, ConnectionError, ValueError, struct.error):
        pass
    finally:
        conn.close()


def serve_codesys() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    """HTTP:80/HTTPS:443 side (repo convention); the detection only uses port 2455."""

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
    threading.Thread(target=serve_codesys, daemon=True).start()
    if os.environ.get("CODESYS_ONLY") != "1":
        from mocklib import serve  # provided by noctis/py-mock-base
        serve(Handler, HTTPServer)
    else:
        threading.Event().wait()
