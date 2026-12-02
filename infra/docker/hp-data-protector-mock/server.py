#!/usr/bin/env python3
"""Minimal HPE Data Protector Inet (TCP 5555) mock — CVE-2016-2004.

Consumer: hp-data-protector/CVE-2016-2004.

Pure byte-string simulation of one Inet EXEC_CMD exchange. No subprocess,
exec, eval or file I/O: the "command" is never run, the mock only recognises
the benign perl argument the feed sends and computes its output itself.

Request: [len:4 BE] + fixed Inet header ending in opcode "28" NUL +
"\\perl.exe" NUL " " + <argument> NUL.

vuln:    unauthenticated EXEC_CMD accepted. For the argument
         -eprint(q(<WORD>).(<A>*<B>)) the reply carries the perl stdout
         "<WORD><A*B>" as UTF-16LE after a 0xFFFE mark, like the real agent.
         DP_DELAY_MS delays that reply, like a slow perl start on a loaded
         host (the feed must still collect it on the same socket).
patched: the request is refused; the error frame echoes the argument back
         (so a feed matching on reflected request text would false-positive).
"""
import os
import re
import socket
import struct
import threading
import time

VULN = os.environ.get("DP_MODE", "patched") == "vuln"
PORT = int(os.environ.get("DP_PORT", "5555"))
DELAY = int(os.environ.get("DP_DELAY_MS", "0")) / 1000.0

EXEC_HEADER = bytes.fromhex("32000101010101010001000100010001010020323800")
PERL = b"\\perl.exe\x00 "
PRINT_ARG = re.compile(r"^-eprint\(q\(([A-Za-z0-9]{1,32})\)\.\(([0-9]{1,6})\*([0-9]{1,6})\)\)$")


def frame(text, code):
    body = b"\xff\xfe" + (code + "\x00 " + text).encode("utf-16-le") + b"\x00\x00"
    return struct.pack(">I", len(body)) + body


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def handle(conn):
    try:
        conn.settimeout(10)
        head = recv_exact(conn, 4)
        if len(head) < 4:
            return
        (n,) = struct.unpack(">I", head)
        if n == 0 or n > 65536:
            return
        body = recv_exact(conn, n)
        if not body.startswith(EXEC_HEADER):
            return
        rest = body[len(EXEC_HEADER):]
        if not rest.startswith(PERL):
            return
        arg = rest[len(PERL):].split(b"\x00", 1)[0].decode("ascii", "replace")
        if not VULN:
            conn.sendall(frame("[12:1625] Request denied, unauthenticated EXEC_CMD: " + arg, "12"))
            return
        m = PRINT_ARG.match(arg)
        out = m.group(1) + str(int(m.group(2)) * int(m.group(3))) if m else ""
        time.sleep(DELAY)
        conn.sendall(frame(out + "\n", "9"))
    except OSError:
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
