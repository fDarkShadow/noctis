#!/usr/bin/env python3
"""Sitecom router Telnet console mock (hard-coded account admin / 1234).

Pure protocol simulation (no subprocess, no file I/O): a login prompt, a password prompt and,
after a successful login, a "# " shell prompt that understands `cmd1; cmd2`, `echo` with $((a+b))
arithmetic expansion and `id`. The terminal echoes the typed command line like a tty would. Every
login attempt is logged to stderr.

SITECOM_MODE
  vuln       admin / 1234 opens the shell; any other account is refused.
  patched    the password was changed: admin / 1234 is refused like anything else.
  acceptall  a honeypot / broken console that gives a shell for ANY account (the feed's random
             account control must suppress the finding).
  noarith    admin / 1234 opens a minimal shell without arithmetic expansion (`echo` prints its
             argument as is, `id` works) -> QoD 75.
  echo       not this bug: a reflector that sends back every line it receives.
"""
import os
import re
import socket
import sys
import threading

MODE = os.environ.get("SITECOM_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "23"))
IAC = 0xFF
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([-+*])\s*(-?\d+)\s*\)\)")


def read_line(conn):
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            if len(conn.recv(2)) < 2:
                return None
            continue
        if c in (0x0A, 0x0D):
            if not buf:
                continue
            break
        if c == 0:
            continue
        buf.append(c)
    return buf.decode("latin-1")


def run(line):
    out = []
    for cmd in line.split(";"):
        cmd = cmd.strip()
        if cmd == "id":
            out.append("uid=0(root) gid=0(root)")
        elif cmd.startswith("echo "):
            arg = cmd[5:]
            if MODE != "noarith":
                def calc(m):
                    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
                    return str(a + b if op == "+" else a - b if op == "-" else a * b)
                arg = ARITH.sub(calc, arg)
            out.append(arg)
    return "\r\n".join(out)


def handle(conn):
    try:
        if MODE == "echo":
            conn.sendall(b"login: ")
            while True:
                line = read_line(conn)
                if line is None:
                    return
                conn.sendall(line.encode("latin-1") + b"\r\n# ")
        conn.sendall(b"\r\nSitecom Router\r\n\r\nlogin: ")
        while True:
            user = read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pw = read_line(conn)
            if pw is None:
                return
            print("login received: %r / %r" % (user, pw), file=sys.stderr, flush=True)
            ok = MODE == "acceptall" or (MODE in ("vuln", "noarith") and user == "admin" and pw == "1234")
            if ok:
                break
            conn.sendall(b"\r\nLogin incorrect\r\n\r\nlogin: ")
        conn.sendall(b"\r\n\r\n# ")
        while True:
            line = read_line(conn)
            if line is None or line == "exit":
                return
            res = run(line)
            conn.sendall(line.encode("latin-1") + b"\r\n" + (res.encode("latin-1") + b"\r\n" if res else b"") + b"# ")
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
