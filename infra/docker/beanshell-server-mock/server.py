#!/usr/bin/env python3
"""BeanShell remote server mode (telnet-style console, default TCP 1337) mock.

BSHSRV_MODE:
  vuln     prompt "bsh % ", evaluates print(<expr>); with integer arithmetic and "string" + expr
  patched  nothing listens as a BeanShell console: the port answers "Connection refused" style (closes at once)
  echo     honeypot that shows a "bsh % " prompt and echoes every line back
"""
import os
import re
import socket
import threading

MODE = os.environ.get("BSHSRV_MODE", "patched")
PORT = int(os.environ.get("BSHSRV_PORT", "1337"))
PRINT = re.compile(r'^print\(\s*"([^"]*)"\s*\+\s*\(\s*(\d+)\s*([-+*])\s*(\d+)\s*\)\s*\);?$')


def lines(conn):
    buf = b""
    while True:
        c = conn.recv(1)
        if not c:
            return
        if c in (b"\n", b"\r"):
            if buf:
                yield buf.decode("latin-1")
                buf = b""
            continue
        buf += c


def handle(conn):
    try:
        if MODE == "patched":
            return
        conn.sendall(b"bsh % ")
        for line in lines(conn):
            if MODE == "echo":
                conn.sendall(line.encode("latin-1") + b"\r\nbsh % ")
                continue
            m = PRINT.match(line.strip())
            if m:
                a, op, b = int(m.group(2)), m.group(3), int(m.group(4))
                v = {"+": a + b, "-": a - b, "*": a * b}[op]
                conn.sendall((m.group(1) + str(v)).encode() + b"\r\nbsh % ")
            else:
                conn.sendall(b"bsh % ")
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
