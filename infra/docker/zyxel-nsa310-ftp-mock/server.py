#!/usr/bin/env python3
"""Zyxel NSA310 FTP PASS command injection mock (Pure-FTPd front end).

Pure simulation (no subprocess, no file I/O). USER answers 331; in vuln modes a PASS argument of the
form `'; <cmd>; id;` runs the commands: `echo` with $((a+b)) arithmetic expansion and `id`, and their
output precedes the 530 login failure in the same reply.

NSA310_MODE
  vuln     injected commands run (arithmetic + id).
  noarith  minimal shell: `echo` prints its argument as is, `id` works -> QoD 75.
  patched  the password is never run: plain 530.
  echo     not this bug: a server that repeats every line it receives in its 500 reply.
  other    same injection, but the greeting does not name Pure-FTPd (gate must keep the feed quiet).
FTP_PORT listening port (default 21).
"""
import os
import re
import socket
import threading

MODE = os.environ.get("NSA310_MODE", "patched")
PORT = int(os.environ.get("FTP_PORT", "21"))
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([-+*])\s*(-?\d+)\s*\)\)")
GREETING = (b"220---------- Welcome to Pure-FTPd [privsep] ----------\r\n"
            b"220-You are user number 1 of 50 allowed.\r\n220 Please enter your username.\r\n")
if MODE == "other":
    GREETING = b"220 Generic FTP Server ready.\r\n"


def run(pw):
    """Output of the injected commands in a PASS argument that starts with a quote."""
    if not (pw.startswith("'") and ";" in pw):
        return ""
    out = []
    for cmd in pw[1:].split(";"):
        cmd = cmd.strip()
        if cmd == "id":
            out.append("uid=1000(admin) gid=1000(admin)")
        elif cmd.startswith("echo "):
            arg = cmd[5:]
            if MODE != "noarith":
                def calc(m):
                    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
                    return str(a + b if op == "+" else a - b if op == "-" else a * b)
                arg = ARITH.sub(calc, arg)
            out.append(arg)
    return "".join(o + "\r\n" for o in out)


def session(conn):
    try:
        conn.sendall(GREETING)
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.strip().decode("latin-1")
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd == "QUIT":
                    conn.sendall(b"221 Goodbye.\r\n")
                    return
                if MODE == "echo":
                    conn.sendall(("500 ?%s\r\n" % line).encode("latin-1"))
                elif cmd == "USER":
                    conn.sendall(("331 User %s OK. Password required\r\n" % arg).encode("latin-1"))
                elif cmd == "PASS":
                    out = run(arg) if MODE in ("vuln", "noarith", "other") else ""
                    conn.sendall(out.encode("latin-1") + b"530 Login authentication failed\r\n")
                else:
                    conn.sendall(b"500 Unknown command\r\n")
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
        threading.Thread(target=session, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
